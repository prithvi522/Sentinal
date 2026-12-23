"""Passive flow engine: metadata in, intelligence out; no return traffic."""
from __future__ import annotations
import asyncio, hashlib, math, time, uuid
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any
from app.db.session import SessionLocal as _default_session_factory, contextual_session_factory
SessionLocal = contextual_session_factory(_default_session_factory)
from app.models.threat_event import ThreatEvent
from app.models.unidirectional import NetworkBaseline, UnidirectionalAlert, UnidirectionalFlow
from app.services.websocket_manager import ConnectionManager
from app.core.config import settings
from app.services.unidirectional.ml import anomaly_model
from app.services.unidirectional.features import ngram_score
from app.services.unidirectional.protected_networks import classify_packet_direction, get_protected_network_configuration

SCENARIOS={"normal":"Normal traffic","syn_flood":"SYN flood","udp_amplification":"UDP amplification","spoofed_source_flood":"Spoofed-source flood","c2":"C2 beaconing","dga":"DGA domain","dns_tunnel":"DNS tunnelling","tls_malware":"Encrypted metadata anomaly","port_scan":"Port scan","host_scan":"Host scan","exfiltration":"Data exfiltration"}
def entropy(v:str)->float:
 c=Counter(v); return -sum((n/len(v))*math.log2(n/len(v)) for n in c.values()) if v else 0.
def dga_score(domain:str)->float:
 l=domain.split('.')[0]; return min(1.,entropy(l)/4.5*.75+sum(c.isdigit() for c in l)/max(len(l),1)*.25)

class PassiveTrafficEngine:
 def __init__(self):
  self.mode,self.scenario,self.speed="STOPPED","normal",1.; self.flow_count=self.alert_count=0
  self.flows,self.alerts,self.timeline=deque(maxlen=1000),deque(maxlen=500),deque(maxlen=900)
  self.demo_flows,self.demo_alerts=deque(maxlen=500),deque(maxlen=250)
  self.metric_events=deque(maxlen=10000)
  self.task=self.replay_task=None; self.ws=ConnectionManager(); self.queue=asyncio.Queue(maxsize=1000)
  self.worker_tasks=[];self.worker_sources=set();self.source_destinations={};self.source_ports={};self.recent_alert_keys={}
  self.last_successful_ingestion_at=None
  self.source_metrics={name:{"flows_processed":0,"alerts_generated":0,"queue_drops":0,"processing_errors":0,"analysis_latency_total_ms":0.0,"alert_generation_latency_total_ms":0.0} for name in ("live_sensor","pcap_replay")}
  self.replay={"running":False,"processed":0,"alerts":0,"total":0,"speed":1.,"average_latency_ms":0.}; self.benchmarks=deque(maxlen=10);self.demo_benchmarks=deque(maxlen=10)
 def overview(self):
  now=time.monotonic()
  while self.metric_events and now-self.metric_events[0][0]>60:
   self.metric_events.popleft()
  events=list(self.metric_events)
  elapsed=now-events[0][0] if len(events)>1 else 0
  rates_available=elapsed>=1
  worker_count=sum(not task.done() for task in self.worker_tasks)
  protected_configuration=get_protected_network_configuration()
  observed_sources=sorted({flow.get("source_kind", "unknown") for flow in self.flows})
  def source_traffic(source_name):
   source_events=[item for item in events if item[3]==source_name]
   source_elapsed=source_events[-1][0]-source_events[0][0] if len(source_events)>1 else 0
   available=source_elapsed>=1
   return {"packets_per_second":round(sum(item[1] for item in source_events)/source_elapsed,2) if available else None,"bytes_per_second":round(sum(item[2] for item in source_events)/source_elapsed,2) if available else None,"flows_per_second":round(len(source_events)/source_elapsed,3) if available else None,"measurement_window_seconds":round(source_elapsed,2) if available else None,"flows_processed":self.source_metrics[source_name]["flows_processed"],"alerts_generated":self.source_metrics[source_name]["alerts_generated"],"queue_drops":self.source_metrics[source_name]["queue_drops"]}
  live_traffic=source_traffic("live_sensor")
  replay_traffic=source_traffic("pcap_replay")
  return {
   "air_gap":{"mode":"PASSIVE_METADATA","read_only":True,"ingestion":"READY" if worker_count else "STOPPED","direction":protected_configuration.status.upper(),"return_path":"NOT_VERIFIED_BY_SOFTWARE","payload_decryption":"NOT_PERFORMED","active_probes":0,"packet_injection":0,"physical_one_way_isolation":"NOT_VERIFIED_BY_SOFTWARE"},
   "source_status":{"state":"OBSERVED" if self.flow_count else "WAITING_FOR_SOURCE" if worker_count else "UNAVAILABLE","observed_sources":observed_sources,"workers_running":worker_count},
   "traffic":{"packets_per_second":live_traffic["packets_per_second"],"bytes_per_second":live_traffic["bytes_per_second"],"flows_per_second":live_traffic["flows_per_second"],"measurement_window_seconds":live_traffic["measurement_window_seconds"],"active_flows":None,"retained_flows":len({flow.get("flow_id") for flow in self.flows}),"sources":{"live_sensor":live_traffic,"pcap_replay":replay_traffic}},
   "pipeline":{"queue_depth":self.queue.qsize(),"flows_processed_total":self.flow_count,"alerts_generated_total":self.alert_count,"workers":worker_count,"active_worker_sources":sorted(self.worker_sources)},
   "last_successful_ingestion_at":self.last_successful_ingestion_at,
   "source_metrics":{name:dict(values) for name,values in self.source_metrics.items()},
   "ml":{"model":anomaly_model.version,"available":anomaly_model.available,"mode":"local_optional"},
   "simulation":{"mode":self.mode,"scenario":self.scenario,**self.replay,"demo_alerts":list(self.demo_alerts)[:100],"demo_flows":list(self.demo_flows)[:100]},
   "timeline":list(self.timeline)[-60:],"alerts":list(self.alerts)[:100],"flows":list(self.flows)[:200]
  }
 async def start_workers(self,source="explicit_action"):
  self.worker_sources.add(source)
  if self.worker_tasks:return
  async def worker():
   while True:
    raw,source=await self.queue.get()
    try:await self.analyse(raw,source=source)
    except Exception:
     metric_source=self._metric_source(source)
     if metric_source:self.source_metrics[metric_source]["processing_errors"]+=1
    finally:self.queue.task_done()
  self.worker_tasks=[asyncio.create_task(worker()) for _ in range(max(1,settings.unidirectional_workers))]
 async def stop_workers(self,source=None):
  if source is None:self.worker_sources.clear()
  else:self.worker_sources.discard(source)
  if self.worker_sources:return
  if self.worker_tasks:
   try:await asyncio.wait_for(self.queue.join(),timeout=5)
   except asyncio.TimeoutError:pass
   for task in self.worker_tasks:task.cancel()
   await asyncio.gather(*self.worker_tasks,return_exceptions=True)
   self.worker_tasks=[]
 async def submit(self,raw,source="flow_record"):
  try:self.queue.put_nowait((raw,source));return True
  except asyncio.QueueFull:
   metric_source=self._metric_source(source)
   if metric_source:self.source_metrics[metric_source]["queue_drops"]+=1
   return False
 def _metric_source(self,source):
  if source=="live_passive_feed":return "live_sensor"
  if source=="sih_replay":return "pcap_replay"
  return None
 async def start(self,scenario:str,speed:float=1.):
  if scenario not in SCENARIOS: raise ValueError("Unsupported passive simulation scenario")
  await self.stop(); self.mode,self.scenario,self.speed="RUNNING",scenario,min(max(speed,.5),100); self.task=asyncio.create_task(self._stream()); return self.overview()
 async def stop(self):
  self.mode="STOPPED"
  for t in (self.task,self.replay_task):
   if t and t is not asyncio.current_task(): t.cancel()
  self.task=self.replay_task=None; self.replay["running"]=False; return self.overview()
 async def shutdown(self):
  await self.stop()
  await self.stop_workers()
 async def pause(self): self.mode="PAUSED"; return self.overview()
 def reset(self): self.demo_flows.clear();self.demo_alerts.clear();self.replay.update({"running":False,"processed":0,"alerts":0,"total":0,"average_latency_ms":0.});return self.overview()
 async def _stream(self):
  while self.mode!="STOPPED":
   if self.mode=="RUNNING": await self.analyse(self.synthetic_flow(self.scenario),simulation=self.scenario,source="sih_demo")
   await asyncio.sleep(1/self.speed)
 def synthetic_flow(self,s):
  b={"source_ip":"10.10.2.15","destination_ip":"203.0.113.42","source_port":52144,"destination_port":443,"protocol":"TCP","packet_count":10,"byte_count":12000,"duration_seconds":10,"iat_mean":1,"iat_std":.4,"unique_ports":1,"unique_destinations":1,"inbound_bytes":10000,"outbound_bytes":2000,"dns_queries":[]}
  v={"syn_flood":{"packet_count":3000,"duration_seconds":2,"syn_rate":1450},"udp_amplification":{"protocol":"UDP","packet_count":4000,"byte_count":8000000,"duration_seconds":2},"spoofed_source_flood":{"packet_count":3500,"duration_seconds":2},"c2":{"packet_count":8,"duration_seconds":240,"iat_mean":30,"iat_std":1},"dga":{"protocol":"DNS","destination_port":53,"dns_queries":["x7k29asd91kqz8vn4m2.example.com"]},"dns_tunnel":{"protocol":"DNS","destination_port":53,"dns_queries":["a9dk3lx0m2p4q8s6z7r5n1b2c3d4e5f6.payload.example.com"]*12},"tls_malware":{"packet_count":180,"duration_seconds":2,"iat_mean":.02,"iat_std":.001,"ja3":"unrecognized"},"port_scan":{"packet_count":80,"duration_seconds":2,"unique_ports":42},"host_scan":{"packet_count":80,"duration_seconds":2,"unique_destinations":30},"exfiltration":{"packet_count":700,"byte_count":15000000,"duration_seconds":20,"inbound_bytes":150000,"outbound_bytes":15000000,"direction":"OUTBOUND"}}
  return {**b,**v.get(s,{})}
 def _flow_for_test(self,s):
  raw=self.synthetic_flow(s);p=raw["packet_count"];d=raw["duration_seconds"]
  return {"protocol":raw["protocol"],"packets_per_second":p/d,"packet_count":p,"iat_mean":raw.get("iat_mean",0),"iat_std":raw.get("iat_std",0),"destination_port":raw.get("destination_port",0),"ja3":raw.get("ja3"),"unique_ports":raw.get("unique_ports",1),"unique_destinations":raw.get("unique_destinations",1),"outbound_bytes":raw.get("outbound_bytes"),"inbound_bytes":raw.get("inbound_bytes"),"direction":raw.get("direction", "UNKNOWN"),"dns_queries":raw.get("dns_queries",[])}
 async def analyse(self,raw:dict[str,Any],simulation:str|None=None,source:str="observed"):
  if simulation is not None or raw.get("simulated") is True:
   return await self.analyse_demo(raw,simulation or "demo",source)
  analysis_started=time.perf_counter()
  now=datetime.now(timezone.utc).isoformat()
  if raw.get("timestamp"):
   try:
    event_time=datetime.fromisoformat(str(raw["timestamp"]).replace("Z","+00:00"))
    now=(event_time if event_time.tzinfo else event_time.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()
   except (TypeError,ValueError,OverflowError):pass
  p=max(int(raw.get("packet_count",1)),1); b=max(int(raw.get("byte_count",0)),0)
  duration_value=raw.get("duration_seconds")
  d=float(duration_value) if duration_value is not None and float(duration_value)>0 else None
  rate=p/d if d is not None else None
  byte_rate=b/d if d is not None else None
  src,dst=raw.get("source_ip","0.0.0.0"),raw.get("destination_ip","0.0.0.0");self.source_destinations.setdefault(src,set()).add(dst);self.source_ports.setdefault(src,set()).add(int(raw.get("destination_port",0)))
  provided_direction=str(raw.get("direction") or "").upper()
  direction=provided_direction if simulation is not None and provided_direction in {"INBOUND","OUTBOUND","INTERNAL","EXTERNAL","UNKNOWN"} else classify_packet_direction(raw.get("source_ip"),raw.get("destination_ip"))
  inbound_value,outbound_value=raw.get("inbound_bytes"),raw.get("outbound_bytes")
  if inbound_value is not None and outbound_value is not None:
   inbound,outbound=int(inbound_value),int(outbound_value)
  elif direction=="INBOUND": inbound,outbound=b,0
  elif direction=="OUTBOUND": inbound,outbound=0,b
  else: inbound=outbound=None
  direction_totals={name:{"packets":p if direction==name else 0,"bytes":b if direction==name else 0} for name in ("INBOUND","OUTBOUND","INTERNAL","EXTERNAL","UNKNOWN")}
  feature_number=lambda name: float(raw[name]) if raw.get(name) is not None else None
  f={"flow_id":raw.get("flow_id") or hashlib.sha256(f"{src}{dst}{now}".encode()).hexdigest()[:20],"timestamp":now,"source_ip":src,"destination_ip":dst,"source_port":int(raw.get("source_port",0)),"destination_port":int(raw.get("destination_port",0)),"protocol":str(raw.get("protocol","TCP")).upper(),"packet_count":p,"byte_count":b,"duration_seconds":d,"packets_per_second":rate,"bytes_per_second":byte_rate,"iat_mean":feature_number("iat_mean"),"iat_std":feature_number("iat_std"),"syn_rate":feature_number("syn_rate"),"unique_ports":int(raw["unique_ports"]) if raw.get("unique_ports") is not None else len(self.source_ports[src]),"unique_destinations":int(raw["unique_destinations"]) if raw.get("unique_destinations") is not None else len(self.source_destinations[src]),"inbound_bytes":inbound,"outbound_bytes":outbound,"internal_bytes":b if direction=="INTERNAL" else 0,"external_bytes":b if direction=="EXTERNAL" else 0,"unknown_direction_bytes":b if direction=="UNKNOWN" else 0,"directional_statistics":direction_totals,"outbound_inbound_ratio":outbound/max(inbound,1) if inbound is not None and outbound is not None else None,"dns_queries":list(raw.get("dns_queries",[]))[:50],"ja3":raw.get("ja3"),"tls_version":raw.get("tls_version"),"cipher":raw.get("cipher"),"metadata_only":True,"payload_decryption":"DISABLED","direction":direction}
  f["capture_id"]=raw.get("capture_id")
  f["source_provenance"]=raw.get("source_provenance") or ("LIVE_CAPTURE" if source=="live_passive_feed" else "OFFLINE_PCAP_REPLAY" if source=="sih_replay" else "NORMALIZED_FLOW")
  source_type="LIVE_SENSOR" if source=="live_passive_feed" else "PCAP_REPLAY" if source=="sih_replay" else "NORMALIZED_FLOW"
  f.update({"origin":"sih26145","simulated":False,"source_kind":source,"source_type":source_type})
  anomaly_model.learn(f);f["ml_anomaly_score"]=anomaly_model.score(f)
  detection_started=time.perf_counter();ds=self.detect(f, include_flow_ddos=False);a=self.fuse(f,ds)
  detection_latency_ms=(time.perf_counter()-detection_started)*1000
  if a:
    a.update({"origin":"sih26145","simulated":False,"source_kind":source,"source_type":source_type,"capture_id":f.get("capture_id"),"sensor_mode":"OFFLINE_PCAP_REPLAY" if source=="sih_replay" else "LIVE_SENSOR" if source=="live_passive_feed" else "NORMALIZED_FLOW","supporting_features":[{"detector":item["method"],"features":item["evidence"]} for item in ds],"features":{key:f.get(key) for key in ("packet_count","byte_count","duration_seconds","packets_per_second","bytes_per_second","direction","syn_rate","iat_mean","iat_std","unique_ports","unique_destinations","ja3","tls_version")}})
    a["evidence"]["supporting_features"]=a["supporting_features"]
  self.flow_count+=1;self.flows.appendleft(f);self.persist_flow(f)
  metric_source=self._metric_source(source)
  self.last_successful_ingestion_at=datetime.now(timezone.utc).isoformat()
  if metric_source:
   metrics=self.source_metrics[metric_source];metrics["flows_processed"]+=1;metrics["analysis_latency_total_ms"]+=max(0.0,(time.perf_counter()-analysis_started)*1000)
  observed_at=time.monotonic();self.metric_events.append((observed_at,p,b,metric_source));self.timeline.append({"timestamp":now,"packets_per_second":f["packets_per_second"],"bytes_per_second":f["bytes_per_second"],"packet_count":p,"byte_count":b,"source":source})
  if a:
   self.alerts.appendleft(a);self.alert_count+=1;self.persist(a)
   if metric_source:
    metrics=self.source_metrics[metric_source];metrics["alerts_generated"]+=1;metrics["alert_generation_latency_total_ms"]+=detection_latency_ms
   await self.ws.broadcast_json({"type":"alert","channel":"unidirectional_alert","data":a,"payload":a})
  await self.ws.broadcast_json({"type":"flow","channel":"unidirectional_flow","data":f,"payload":f});await self.ws.broadcast_json({"type":"metrics","channel":"unidirectional_metrics","data":self.overview(),"payload":self.overview()});await self.ws.broadcast_json({"channel":"unidirectional_update","payload":self.overview()});return {"flow":f,"alert":a}
 async def analyse_demo(self,raw:dict[str,Any],scenario:str,source:str):
  now=datetime.now(timezone.utc).isoformat();p=max(int(raw.get("packet_count",1)),1);b=max(int(raw.get("byte_count",0)),0);d=max(float(raw.get("duration_seconds",1)),.001)
  flow_id=raw.get("flow_id") or f"DEMO-{uuid.uuid4().hex[:16]}"
  direction=str(raw.get("direction") or "UNKNOWN").upper()
  f={"flow_id":flow_id,"timestamp":now,"source_ip":raw.get("source_ip","0.0.0.0"),"destination_ip":raw.get("destination_ip","0.0.0.0"),"source_port":int(raw.get("source_port",0)),"destination_port":int(raw.get("destination_port",0)),"protocol":str(raw.get("protocol","TCP")).upper(),"packet_count":p,"byte_count":b,"duration_seconds":d,"packets_per_second":p/d,"bytes_per_second":b/d,"iat_mean":float(raw.get("iat_mean",0)),"iat_std":float(raw.get("iat_std",0)),"syn_rate":float(raw.get("syn_rate",0)),"unique_ports":int(raw.get("unique_ports",1)),"unique_destinations":int(raw.get("unique_destinations",1)),"inbound_bytes":raw.get("inbound_bytes"),"outbound_bytes":raw.get("outbound_bytes"),"dns_queries":list(raw.get("dns_queries",[]))[:50],"ja3":raw.get("ja3"),"tls_version":raw.get("tls_version"),"cipher":raw.get("cipher"),"direction":direction,"metadata_only":True,"payload_decryption":"DISABLED","origin":"sih_benchmark" if scenario=="benchmark" else "sih_demo","simulated":True,"label":"DEMO / SIMULATED","source_kind":source}
  detections=self.detect(f);alert=self.fuse(f,detections)
  if scenario!="benchmark":
   if alert:
    alert.update({"origin":"sih_demo","simulated":True,"label":"DEMO / SIMULATED"});self.demo_alerts.appendleft(alert)
    await self.ws.broadcast_json({"type":"demo_alert","channel":"unidirectional_demo_alert","data":alert,"payload":alert})
   self.demo_flows.appendleft(f)
   await self.ws.broadcast_json({"type":"demo_flow","channel":"unidirectional_demo_flow","data":f,"payload":f})
  await self.ws.broadcast_json({"type":"metrics","channel":"unidirectional_metrics","data":self.overview(),"payload":self.overview()})
  await self.ws.broadcast_json({"channel":"unidirectional_update","payload":self.overview()})
  return {"flow":f,"alert":alert,"simulated":True}
 def detect(self,f, *, include_flow_ddos=True):
  o=[];r=f["packets_per_second"]
  if include_flow_ddos and r is not None and r>=500:o.append({"class":"SYN_FLOOD" if f["protocol"]=="TCP" else "UDP_AMPLIFICATION" if f["protocol"]=="UDP" else "SPOOFED_SOURCE_FLOOD","score":min(1,r/1500),"method":"ddos_heuristic","evidence":{"packets_per_second":round(r,2),"syn_rate":f.get("syn_rate")}})
  if f["packet_count"]>=4 and f["iat_mean"] is not None and f["iat_mean"]>0 and f["iat_std"] is not None and f["iat_std"]/f["iat_mean"]<.1:o.append({"class":"C2_BEACON","score":round(1-f["iat_std"]/f["iat_mean"],3),"method":"periodicity","evidence":{"mean_interval":f["iat_mean"],"interval_std":f["iat_std"]}})
  for q in f["dns_queries"]:
   l=q.split('.')[0];s=min(1,dga_score(q)+ngram_score(l)*.15);t=min(1,entropy(l)/4.5*.55+min(len(l)/60,1)*.3+min(len(f["dns_queries"])/10,1)*.15)
   if s>=.65:o.append({"class":"DGA","score":s,"method":"dns_entropy","evidence":{"domain":q,"entropy":round(entropy(l),3),"dga_score":s}})
   if t>=.7:o.append({"class":"DNS_TUNNEL","score":round(t,3),"method":"dns_tunnelling","evidence":{"query_length":len(l),"subdomain_entropy":round(entropy(l),3),"query_frequency":len(f["dns_queries"]),"dns_tunneling_score":round(t,3)}})
  if f["ja3"]=="unrecognized" or(f["destination_port"]==443 and f["packet_count"]>100 and f["iat_mean"] and f["iat_std"] is not None and f["iat_std"]/f["iat_mean"]<.1):o.append({"class":"ENCRYPTED_SESSION_ANOMALY","score":.78,"method":"tls_metadata_anomaly","evidence":{"ja3":f["ja3"],"payload_not_decrypted":True}})
  if max(f["unique_ports"],f["unique_destinations"])>=16:o.append({"class":"RECONNAISSANCE","score":min(1,max(f["unique_ports"],f["unique_destinations"])/40),"method":"fanout_heuristic","evidence":{"unique_ports":f["unique_ports"],"unique_destinations":f["unique_destinations"],"scan_velocity":round(r,2) if r is not None else None}})
  inbound=f.get("inbound_bytes");outbound=f.get("outbound_bytes")
  ratio=outbound/max(inbound,1) if inbound is not None and outbound is not None else None
  if f.get("direction")=="OUTBOUND" and outbound is not None and outbound>=5000000 and ratio is not None and ratio>=2:o.append({"class":"DATA_EXFILTRATION","score":min(1,.5+ratio/10),"method":"flow_asymmetry","evidence":{"outbound_bytes":outbound,"inbound_bytes":inbound,"byte_ratio":round(ratio,2)}})
  return o
 def fuse(self,f,ds):
  if not ds:return None
  x=max(ds,key=lambda a:a["score"]);risk=round(x["score"]*100);sev="CRITICAL" if risk>=90 else "HIGH" if risk>=75 else "MEDIUM" if risk>=50 else "LOW"
  return {"alert_id":f"ALT-{datetime.now(timezone.utc):%Y}-{uuid.uuid4().hex[:6].upper()}","timestamp":f["timestamp"],"flow_id":f["flow_id"],"threat_class":x["class"],"severity":sev,"severity_interpretation":"Rounded risk score thresholds: CRITICAL >= 90, HIGH >= 75, MEDIUM >= 50, otherwise LOW.","confidence":round(min(.99,.45+x["score"]*.5+min(len(ds)*.03,.09)),3),"confidence_interpretation":"Uncalibrated heuristic ensemble score; not a statistical probability.","confidence_formula":"min(0.99, 0.45 + 0.5 * highest_detector_score + min(0.03 * detector_count, 0.09)); rounded to three decimals.","risk_score":risk,"source":f["source_ip"],"destination":f["destination_ip"],"protocol":f["protocol"],"evidence":{"signals":[d["evidence"] for d in ds],"final_score":x["score"]},"detection_method":"+".join(d["method"] for d in ds),"model":"ensemble-v1","metadata_only":True,"recommended_action":"Investigate observed endpoint and preserve evidence. This passive system cannot issue containment commands."}
 def persist(self,a):
  db=SessionLocal()
  try:db.add(ThreatEvent(event_type=a["threat_class"],source_ip=a["source"],severity=a["severity"],confidence=a["confidence"],description="Passive unidirectional detection",event_metadata=a));db.add(UnidirectionalAlert(alert_id=a["alert_id"],flow_id=a["flow_id"],threat_class=a["threat_class"],severity=a["severity"],confidence=a["confidence"],risk_score=a["risk_score"],source_ip=a["source"],destination_ip=a["destination"],protocol=a["protocol"],evidence=a["evidence"],detection_method=a["detection_method"],model_name=a["model"]));db.commit()
  finally:db.close()
 def persist_flow(self,f):
  db=SessionLocal()
  try:
   db.add(UnidirectionalFlow(flow_id=f["flow_id"],source_ip=f["source_ip"],destination_ip=f["destination_ip"],protocol=f["protocol"],packet_count=f["packet_count"],byte_count=f["byte_count"],duration_seconds=f["duration_seconds"],features=f));base=db.query(NetworkBaseline).filter(NetworkBaseline.source_ip==f["source_ip"]).first()
   if base is None: db.add(NetworkBaseline(source_ip=f["source_ip"],sample_count=1,mean_bytes=f["byte_count"],mean_packets=f["packet_count"]))
   else:
    n=base.sample_count+1;base.mean_bytes=(base.mean_bytes*base.sample_count+f["byte_count"])/n;base.mean_packets=(base.mean_packets*base.sample_count+f["packet_count"])/n;base.sample_count=n
   db.commit()
  finally:db.close()
 async def start_replay(self,scenarios,speed):
  if self.replay["running"]:raise ValueError("Replay already running")
  self.replay.update({"running":True,"processed":0,"alerts":0,"total":len(scenarios),"speed":speed,"average_latency_ms":0.})
  async def run():
   ts=[]
   try:
    for s in scenarios:
     if s not in SCENARIOS:continue
     t=time.perf_counter();z=await self.analyse(self.synthetic_flow(s),s);ts.append((time.perf_counter()-t)*1000);self.replay["processed"]+=1;self.replay["alerts"]+=bool(z["alert"]);self.replay["average_latency_ms"]=round(sum(ts)/len(ts),2);await asyncio.sleep(1/speed)
   finally:self.replay["running"]=False
  self.replay_task=asyncio.create_task(run());return self.replay
 async def benchmark(self,flows):
  t=time.perf_counter()
  for _ in range(flows):await self.analyse(self.synthetic_flow("normal"),simulation="benchmark",source="sih_benchmark")
  s=time.perf_counter()-t;r={"timestamp":datetime.now(timezone.utc).isoformat(),"flows_tested":flows,"elapsed_seconds":round(s,4),"measured_flows_per_second":round(flows/max(s,.000001),2),"origin":"sih_benchmark","simulated":True,"label":"DEMO / SIMULATED","dataset_type":"synthetic-demo","note":"Synthetic demo workload only; excluded from observed traffic, detection counts, and real benchmark results. This is not a detection-accuracy or production-capacity result."};self.demo_benchmarks.appendleft(r)
  return r
traffic_engine=PassiveTrafficEngine()
