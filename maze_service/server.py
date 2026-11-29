from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json,os
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  if self.path.split('?')[0] == '/verify': self.reply(200,{'code':'svc-04e94fead5'})
  else:self.reply(404,{'error':'not_found'})
 def reply(self,status,data):
  body=json.dumps(data).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT','8765'))),Handler).serve_forever()
