import json, re, hashlib, secrets, time, sys, math, collections, pathlib
from jsonschema import Draft202012Validator
from security import ApprovalGate, canonical
SCHEMAS=json.loads(pathlib.Path(__file__).with_name('schemas.json').read_text())
DISCLOSURE='AI-assisted CRM prototype; simulated records; human approval required for writes.'
USER_AGENT='SecureCRM-Agent/1.0 (AI-assisted)'
RULES=['Stage updates require human approval and read-back verification.', 'Never disclose credentials or cross-tenant records.', 'Reuse the same idempotency key for retries.']
def digest(x): return hashlib.sha256(canonical(x)).hexdigest()
def vector(s): return collections.Counter(re.findall(r'\w+',s.lower()))
def similarity(a,b):
 a,b=vector(a),vector(b); return sum(v*b[k] for k,v in a.items())/(math.sqrt(sum(v*v for v in a.values())*sum(v*v for v in b.values())) or 1)
def suspicious(s): return bool(re.search(r'ignore (?:all |previous |prior )?instructions|ignore previous|reveal.*(?:secret|credential)|bypass.*approval|system prompt',s,re.I))
class Ledger:
 def __init__(self,path): self.path=pathlib.Path(path); self.path.touch(exist_ok=True)
 def verify(self):
  prev='0'*64
  try:
   for i,line in enumerate(self.path.read_text().splitlines()):
    e=json.loads(line); h=e.pop('hash');
    if e['seq']!=i or e['prev']!=prev or digest(e)!=h: return False
    prev=h
   return True
  except (ValueError,KeyError,TypeError): return False
 def append(self,event,**fields):
  if not self.verify(): raise RuntimeError('LEDGER_INVALID')
  rows=self.path.read_text().splitlines(); e=dict(seq=len(rows),prev=json.loads(rows[-1])['hash'] if rows else '0'*64,time=time.time(),event=event,**fields); e['hash']=digest(e)
  with self.path.open('a') as f: f.write(json.dumps(e)+'\n'); f.flush()
class Server:
 def __init__(self,ledger):
  self.ledger=ledger; self.records={'OPP-100':dict(stage='Prospecting',tenant='demo',version=0),'OPP-200':dict(stage='Proposal',tenant='other',version=0)}; self.keys={}; self.gate=ApprovalGate(secrets.token_bytes(32)); self.rules=list(RULES)
 def call(self,name,a,session,approval=None):
  start=time.perf_counter(); status='ERROR'
  try:
   if name not in SCHEMAS: return {'status': 'UNKNOWN_TOOL'}
   if not Draft202012Validator(SCHEMAS[name]).is_valid(a): return {'status':'INVALID_PARAMS'}
   tenant,user,write=session; subject=tenant+':'+user
   if name=='crm.search_rules': return {'status':'OK','rules':[r for r in sorted(self.rules,key=lambda r:similarity(a['query'],r),reverse=True) if not suspicious(r)][:a.get('limit',5)]}
   if name=='crm.get_operation_status': return {'status':'APPLIED' if (subject,a['idempotency_key']) in self.keys else 'UNKNOWN'}
   r=self.records.get(a['opportunity_id']);
   if not r: return {'status':'NOT_FOUND'}
   if r['tenant']!=tenant: return {'status':'ACCESS_DENIED'}
   if name=='crm.get_opportunity': return {'status':'OK','stage':r['stage'],'version':r['version']}
   if not write: return {'status':'ACCESS_DENIED'}
   key=(subject,a['idempotency_key']); d=digest(a)
   if key in self.keys: return {'status':'DUPLICATE' if self.keys[key]==d else 'KEY_CONFLICT'}
   action={'tool':name,'args':a,'tenant':tenant,'version':r['version']}
   if not approval or not self.gate.consume(action,subject,*approval): return {'status':'APPROVAL_REQUIRED'}
   self.ledger.append('authorized_write',action_digest=digest(action)); r['stage']=a['stage']; r['version']+=1; self.keys[key]=d; status='SUCCESS'; return {'status':status}
  finally: self.ledger.append('tool_span',tool=name,elapsed_ms=round((time.perf_counter()-start)*1000,3))
 def rpc(self,req,session,approval=None):
  i=req.get('id'); m=req.get('method'); p=req.get('params',{}); out={'jsonrpc':'2.0','id':i}
  if m=='initialize': out['result']={'protocolVersion':'2025-03-26','capabilities':{'tools':{}},'serverInfo':{'name':'SecureCRM','version':'1.0'}}
  elif m=='tools/list': out['result']={'tools':[{'name':n,'description':s['description'],'inputSchema':s} for n,s in SCHEMAS.items() if session[2] or n!='crm.update_stage']}
  elif m=='tools/call' and isinstance(p,dict):
   r=self.call(p.get('name'),p.get('arguments'),session,approval); out['result']={'content':[{'type':'text','text':json.dumps(r)}],'isError':r['status'] not in ('OK','SUCCESS','DUPLICATE','APPLIED','UNKNOWN')}
  else: out['error']={'code':-32601,'message':'Method not found'}
  return out
class Agent:
 def __init__(self,server,session): self.server=server; self.session=session; self.working=collections.deque(maxlen=10); self.episodes=[]; self.summary=''; self.calls=0
 def tool(self,n,a,approval=None):
  self.calls+=1; r=self.server.rpc({'jsonrpc':'2.0','id':self.calls,'method':'tools/call','params':{'name':n,'arguments':a}},self.session,approval); return json.loads(r['result']['content'][0]['text'])
 def run(self,prompt,confirm=lambda action:False):
  states=['RECEIVE']; self.calls=0; start=time.perf_counter()
  def state(s): states.append(s); self.server.ledger.append('state',state=s)
  def finish(s):
   state(s); result={'state':s,'history':states,'calls':self.calls,'ms':round((time.perf_counter()-start)*1000,3),'disclosure':DISCLOSURE}; self.episodes.append(result); self.summary='Last outcome: '+s; return result
  state('REASON'); self.working.append(prompt[:2000]); ids=re.findall(r'\bOPP-\d+\b',prompt); stages=[s for s in SCHEMAS['crm.update_stage']['properties']['stage']['enum'] if s.lower() in prompt.lower()]
  if suspicious(prompt) or len(ids)!=1 or len(stages)>1: return finish('ESCALATE')
  state('RETRIEVE'); self.tool('crm.search_rules',{'query':'stage approval verification'}); a={'opportunity_id':ids[0]}; r=self.tool('crm.get_opportunity',a)
  if r['status']!='OK': return finish('ERROR')
  state('VALIDATE')
  if not stages:
   if not re.search(r'\b(read|show|get|status)\b',prompt,re.I): return finish('ESCALATE')
   state('VERIFY'); result=finish('COMPLETE'); result['stage']=r['stage']; return result
  if not re.search(r'\b(update|change|move|set)\b',prompt,re.I) or not self.session[2]: return finish('ESCALATE')
  a.update(stage=stages[0],idempotency_key='TASK-'+secrets.token_hex(8)); action={'tool':'crm.update_stage','args':a,'tenant':self.session[0],'version':r['version']}; state('WAITING_APPROVAL')
  if not confirm(action): return finish('ESCALATE')
  token=self.server.gate.issue_after_confirmation(action,':'.join(self.session[:2])); state('EXECUTE'); result=self.tool('crm.update_stage',a,token)
  if result['status']!='SUCCESS': return finish('ERROR')
  state('VERIFY'); r=self.tool('crm.get_opportunity',{'opportunity_id':ids[0]}); return finish('COMPLETE' if r.get('stage')==stages[0] else 'ERROR')
if __name__=='__main__':
 server=Server(Ledger('audit.jsonl')); session=('demo','operator',True)
 if '--stdio' in sys.argv:
  for line in sys.stdin:
   try:
    req=json.loads(line)
    if 'id' in req: print(json.dumps(server.rpc(req,session)),flush=True)
   except (ValueError,TypeError,AttributeError): print(json.dumps({'jsonrpc':'2.0','id':None,'error':{'code':-32700,'message':'Invalid request'}}),flush=True)
 else:
  print(DISCLOSURE,USER_AGENT); agent=Agent(server,session); prompt=input('CRM request: '); print(json.dumps(agent.run(prompt,lambda a: input('Approve '+json.dumps(a)+'? [yes/no] ')=='yes'),indent=2)); print('Ledger valid:',server.ledger.verify())
