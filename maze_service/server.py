from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json,os
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  if self.path.split('?')[0] == '/verify': self.reply(200,{'code':'svc-04e94fead5'})
  else:self.reply(404,{'error':'not_found'})
 def do_POST(self):
  try:
   length=int(self.headers.get('Content-Length','0'));data=json.loads(self.rfile.read(length))
  except (ValueError,TypeError):return self.reply(400,{'error':'invalid_json'})
  if self.path.split('?')[0]=='/total':
   items=data.get('items',[])
   try:total=sum((0 if i.get('sku')=='ketchup' else i['price'])*i['qty'] for i in items)+(20 if items else 0)
   except (TypeError,KeyError):return self.reply(400,{'error':'invalid_items'})
   return self.reply(200,{'total':total})
  self.reply(404,{'error':'not_found'})
 def reply(self,status,data):
  body=json.dumps(data).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
if __name__=='__main__':ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT','8765'))),Handler).serve_forever()
