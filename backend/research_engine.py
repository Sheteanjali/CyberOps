"""CyberLab AI reproducible defensive research experiments. Standard library only.
All data are synthetic; no shell, network, real malware or user data.
"""
from __future__ import annotations
import hashlib, json, random, statistics
from datetime import datetime, timezone
from typing import Any

VERSION = '1.0.0'
EXPERIMENTS = {
 'phishing': {'title':'Phishing detector threshold optimization','parameters':{'threshold': [0.1,0.9]},'metric':'f1'},
 'soc': {'title':'SOC event correlation and alert fatigue','parameters':{'window':[1,12], 'min_signals':[1,4]},'metric':'f1'},
 'ransomware': {'title':'Network propagation and containment','parameters':{'detection_delay':[0,12], 'isolation_capacity':[0,8]},'metric':'infection_reduction'},
 'dlp': {'title':'Sensitive data leakage policy evaluation','parameters':{'threshold':[0.1,0.9]},'metric':'leakage_prevention_rate'},
}

def catalog():
 return {'engine':'CyberLab AI Experimental Security Research Engine','version':VERSION,'synthetic_data':True,'experiments':[{'id':k,**v} for k,v in EXPERIMENTS.items()]}

def _confusion(labels, predicted):
 tp=sum(y and p for y,p in zip(labels,predicted)); fp=sum(not y and p for y,p in zip(labels,predicted))
 fn=sum(y and not p for y,p in zip(labels,predicted)); tn=sum(not y and not p for y,p in zip(labels,predicted))
 precision=tp/(tp+fp) if tp+fp else 0.; recall=tp/(tp+fn) if tp+fn else 0.
 return {'tp':tp,'fp':fp,'fn':fn,'tn':tn,'precision':round(precision,4),'recall':round(recall,4),'f1':round(2*precision*recall/(precision+recall),4) if precision+recall else 0.,'false_positive_rate':round(fp/(fp+tn),4) if fp+tn else 0.}

def _dataset(seed, n):
 rng=random.Random(seed); rows=[]
 for i in range(n):
  malicious = rng.random()<0.38
  # Four noisy, partially correlated synthetic signals; never perfect separation.
  signal=[min(1.,max(0.,rng.gauss((.68 if malicious else .30)+rng.uniform(-.09,.09),.21))) for _ in range(4)]
  rows.append({'id':f'S{i:04d}','label':malicious,'signals':signal,'time':i//4,'incident':i//4 if malicious and i%4!=3 else -i-1})
 return rows

def _validate(experiment, parameters):
 if experiment not in EXPERIMENTS: raise ValueError('Unknown experiment')
 if not isinstance(parameters,dict): raise ValueError('Parameters must be an object')
 allowed=EXPERIMENTS[experiment]['parameters']; out={}
 for k,v in parameters.items():
  if k not in allowed:raise ValueError(f'Unknown parameter: {k}')
  if isinstance(v,bool) or not isinstance(v,(int,float)):raise ValueError(f'Numeric parameter required: {k}')
  lo,hi=allowed[k]
  if not lo<=v<=hi:raise ValueError(f'{k} must be between {lo} and {hi}')
  out[k]=float(v)
 return out

def _classification(experiment, seed, n, params):
 rows=_dataset(seed,n); labels=[r['label'] for r in rows]
 if experiment=='phishing':
  scores=[.35*r['signals'][0]+.30*r['signals'][1]+.20*r['signals'][2]+.15*r['signals'][3] for r in rows]
  predictions=[s>=params.get('threshold',.5) for s in scores]
 elif experiment=='dlp':
  scores=[.50*r['signals'][0]+.35*r['signals'][2]+.15*r['signals'][3] for r in rows]
  predictions=[s>=params.get('threshold',.5) for s in scores]
 else:
  window=int(params.get('window',5)); minimum=int(params.get('min_signals',2))
  # Correlation is computed from independently noisy event signals within a time window.
  predictions=[]
  for r in rows:
   nearby=[x for x in rows if abs(x['time']-r['time'])<=window and x['incident']==r['incident']]
   count=sum(sum(z>=.58 for z in x['signals']) for x in nearby)
   predictions.append(count>=minimum)
 result=_confusion(labels,predictions)
 if experiment=='soc':
  result['raw_alerts']=sum(sum(v>=.58 for v in r['signals']) for r in rows)
  result['correlated_alerts']=sum(predictions)
  result['alert_reduction_rate']=round(1-result['correlated_alerts']/max(1,result['raw_alerts']),4)
 if experiment=='dlp':
  result['leakage_prevention_rate']=result['recall']
  result['false_block_rate']=result['false_positive_rate']
 return result

def _ransomware(seed,n,params):
 rng=random.Random(seed); nodes=max(10,min(n,150)); graph={i:set() for i in range(nodes)}
 for i in range(nodes):
  for j in range(i+1,nodes):
   if rng.random()<.055:graph[i].add(j);graph[j].add(i)
 infected={0}; isolated=set(); timeline=[{'tick':0,'infected':1,'isolated':0}]
 delay=int(params.get('detection_delay',4)); capacity=int(params.get('isolation_capacity',2))
 for tick in range(1,19):
  if tick>delay and capacity:
   for host in sorted(infected-isolated)[:capacity]:isolated.add(host)
  new=set()
  for host in sorted(infected-isolated):
   for neighbor in sorted(graph[host]-infected-isolated):
    if rng.random()<.065:new.add(neighbor)
  infected.update(new)
  timeline.append({'tick':tick,'infected':len(infected),'isolated':len(isolated)})
 return {'infected_hosts':len(infected),'total_hosts':nodes,'infection_rate':round(len(infected)/nodes,4),'isolated_hosts':len(isolated),'timeline':timeline}

def _run(experiment,seed,n,params):
 if experiment=='ransomware':return _ransomware(seed,n,params)
 return _classification(experiment,seed,n,params)

def run(experiment: str, seed: int=42, samples: int=120, parameters: dict[str,Any]|None=None, repeats: int=5):
 if isinstance(seed,bool) or not isinstance(seed,int):raise ValueError('seed must be integer')
 if isinstance(samples,bool) or not isinstance(samples,int) or not 20<=samples<=500:raise ValueError('samples must be 20..500')
 if isinstance(repeats,bool) or not isinstance(repeats,int) or not 1<=repeats<=30:raise ValueError('repeats must be 1..30')
 params=_validate(experiment,parameters or {})
 baseline={'phishing':{'threshold':.5},'soc':{'window':5,'min_signals':2},'ransomware':{'detection_delay':4,'isolation_capacity':2},'dlp':{'threshold':.5}}[experiment]
 trial_params={**baseline,**params}
 base_runs=[]; trial_runs=[]
 for k in range(repeats):
  # Same seeds and synthetic data distribution for paired comparison.
  base_runs.append(_run(experiment,seed+k,samples,baseline))
  trial_runs.append(_run(experiment,seed+k,samples,trial_params))
 key='infected_hosts' if experiment=='ransomware' else EXPERIMENTS[experiment]['metric']
 b=[float(x[key]) for x in base_runs]; t=[float(x[key]) for x in trial_runs]
 mean_b=statistics.mean(b);mean_t=statistics.mean(t)
 improvement=(mean_b-mean_t) if experiment=='ransomware' else (mean_t-mean_b)
 delta=[(x-y if experiment=='ransomware' else y-x) for x,y in zip(b,t)]
 ci=1.96*statistics.stdev(delta)/(len(delta)**.5) if len(delta)>1 else None
 config={'experiment':experiment,'seed':seed,'samples':samples,'repeats':repeats,'baseline':baseline,'trial':trial_params,'engine':VERSION}
 return {'experiment':experiment,'title':EXPERIMENTS[experiment]['title'],'simulation':'synthetic','configuration':config,
  'run_id':hashlib.sha256(json.dumps(config,sort_keys=True).encode()).hexdigest()[:16],
  'metric':key,'baseline_mean':round(mean_b,4),'trial_mean':round(mean_t,4),'improvement':round(improvement,4),
  'improvement_ci95_half_width':round(ci,4) if ci is not None else None,
  'baseline_runs':base_runs,'trial_runs':trial_runs,
  'limitations':['Synthetic data only; results do not establish real-world detection performance.',
                 'Normal-approximation confidence interval is descriptive; small sample sizes may be unreliable.',
                 'Scenarios use simplified stochastic models and are not real attacks.']}

def ablation(experiment:str,seed:int=42,samples:int=120,repeats:int=5):
 if experiment=='phishing' or experiment=='dlp':variants=[{'threshold':x} for x in (.3,.4,.5,.6,.7)]
 elif experiment=='soc':variants=[{'window':w,'min_signals':m} for w,m in [(1,2),(3,2),(5,2),(5,3),(8,3)]]
 elif experiment=='ransomware':variants=[{'detection_delay':d,'isolation_capacity':c} for d,c in [(0,2),(2,2),(4,2),(8,2),(4,0),(4,4)]]
 else:raise ValueError('Unknown experiment')
 results=[]
 for p in variants:
  r=run(experiment,seed,samples,p,repeats)
  results.append({'parameters':p,'baseline_mean':r['baseline_mean'],'trial_mean':r['trial_mean'],'improvement':r['improvement'],'run_id':r['run_id']})
 return {'experiment':experiment,'seed':seed,'samples':samples,'repeats':repeats,'metric':r['metric'],'results':results,'simulation':'synthetic'}
