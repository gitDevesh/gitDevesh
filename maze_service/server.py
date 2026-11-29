from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
import json,os,math,hmac,threading
from decimal import Decimal,ROUND_HALF_UP
ORDERS={}
LOCK=threading.RLock()

def total(data):
 if not isinstance(data,dict) or not isinstance(data.get('items'),list):raise ValueError('items must be a list')
 result=Decimal(0)
 for item in data['items']:
  if not isinstance(item,dict):raise ValueError('invalid item')
  qty=item.get('qty');price=item.get('price')
  if isinstance(qty,bool) or not isinstance(qty,(int,float)) or not math.isfinite(qty) or qty<1 or qty!=int(qty):raise ValueError('qty must be a positive whole number')
  if isinstance(price,bool) or not isinstance(price,(int,float)) or not math.isfinite(price) or price<0:raise ValueError('price must be nonnegative')
  result+=(Decimal(0) if item.get('sku')=='ketchup' else Decimal(str(price)))*int(qty)
 if data.get('coupon')=='ROE92':result*=Decimal('0.75')
 return int((result+(20 if data['items'] else 0)).quantize(Decimal(1),rounding=ROUND_HALF_UP))

def reject_constant(s):raise ValueError('invalid JSON constant')
class Handler(BaseHTTPRequestHandler):
 def path_only(self):return self.path.split('?')[0]
 def authorized(self):
  key=os.environ.get('MAZE_API_KEY','');return bool(key) and hmac.compare_digest(self.headers.get('X-Api-Key',''),key)
 def guard(self):
  if not self.authorized():self.reply(401,{'error':'unauthorized'});return False
  return True
 def do_GET(self):
  path=self.path_only()
  if path=='/verify':return self.reply(200,{'code':'svc-04e94fead5'})
  if path=='/orders/summary':
   if not self.guard():return
   with LOCK:summary={'count':len(ORDERS),'revenue':sum(ORDERS.values())}
   return self.reply(200,summary)
  self.reply(404,{'error':'not_found'})
 def do_POST(self):
  path=self.path_only()
  if path in ('/total','/orders') and not self.guard():return
  try:
   length=int(self.headers.get('Content-Length','0'))
   if not 0<=length<=1048576:raise ValueError('invalid body size')
   data=json.loads(self.rfile.read(length),parse_constant=reject_constant)
  except (ValueError,TypeError,UnicodeError):return self.reply(400,{'error':'invalid_json'})
  if path=='/orders':
   if not isinstance(data,dict) or not isinstance(data.get('order_id'),str) or not data['order_id']:return self.reply(400,{'error':'invalid_order_id'})
   oid=data['order_id']
   with LOCK:
    if oid in ORDERS:return self.reply(200,{'order_id':oid,'total':ORDERS[oid]})
    try:value=total(data)
    except (ValueError,TypeError,OverflowError):return self.reply(400,{'error':'invalid_items'})
    ORDERS[oid]=value
   return self.reply(201,{'order_id':oid,'total':value})
  if path=='/total':
   try:value=total(data)
   except (ValueError,TypeError,OverflowError):return self.reply(400,{'error':'invalid_items'})
   return self.reply(200,{'total':value})
  self.reply(404,{'error':'not_found'})
 def reply(self,status,data):
  body=json.dumps(data,allow_nan=False).encode();self.send_response(status);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
if __name__=='__main__':ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT','8765'))),Handler).serve_forever()
