from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json,os,math,hmac

def total(data):
 if not isinstance(data,dict) or not isinstance(data.get('items'),list):raise ValueError('items must be a list')
 result=0
 for item in data['items']:
  if not isinstance(item,dict):raise ValueError('invalid item')
  qty=item.get('qty');price=item.get('price')
  if isinstance(qty,bool) or not isinstance(qty,(int,float)) or not math.isfinite(qty) or qty<1 or qty!=int(qty):raise ValueError('qty must be a positive whole number')
  if isinstance(price,bool) or not isinstance(price,(int,float)) or not math.isfinite(price) or price<0:raise ValueError('price must be nonnegative')
  result+=(0 if item.get('sku')=='ketchup' else price)*int(qty)
 return result+(20 if data['items'] else 0)

def reject_constant(s):raise ValueError('invalid JSON constant')
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  if self.path.split('?')[0] == '/verify': self.reply(200,{'code':'svc-04e94fead5'})
  else:self.reply(404,{'error':'not_found'})
 def do_POST(self):
  if self.path.split('?')[0]=='/total' and not hmac.compare_digest(self.headers.get('X-Api-Key',''),os.environ.get('MAZE_API_KEY','')):
   return self.reply(401,{'error':'unauthorized'})
  if self.path.split('?')[0]=='/total' and not os.environ.get('MAZE_API_KEY'):
   return self.reply(401,{'error':'unauthorized'})
  try:
   length=int(self.headers.get('Content-Length','0'))
   if not 0<=length<=1048576:raise ValueError('invalid body size')
   data=json.loads(self.rfile.read(length),parse_constant=reject_constant)
  except (ValueError,TypeError,UnicodeError):return self.reply(400,{'error':'invalid_json'})
  if self.path.split('?')[0]=='/total':
   try:value=total(data)
   except (ValueError,TypeError,OverflowError):return self.reply(400,{'error':'invalid_items'})
   return self.reply(200,{'total':value})
  self.reply(404,{'error':'not_found'})
 def reply(self,status,data):
  body=json.dumps(data,allow_nan=False).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
if __name__=='__main__':ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT','8765'))),Handler).serve_forever()
