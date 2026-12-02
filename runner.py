import sys,json,resource
from security import run_checked
resource.setrlimit(resource.RLIMIT_CPU,(2,2)); resource.setrlimit(resource.RLIMIT_AS,(128*1024**2,128*1024**2))
try:
 s=sys.stdin.buffer.read(16385); result=json.dumps(run_checked(s.decode())); print(result if len(result)<65536 else '{"error":"output limit"}')
except Exception as e: print(json.dumps({'error':type(e).__name__}))
