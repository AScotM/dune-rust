// SPDX-License-Identifier: GPL-3.0-only
//! Dune: read-only Linux network anomaly observatory.
#![forbid(unsafe_code)]
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::{BTreeMap, VecDeque}, fs, io::{self, Read, Write, IsTerminal}, net::{TcpListener, TcpStream}, sync::{Arc, Mutex, atomic::{AtomicUsize, Ordering}}, thread, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

const METRICS: [&str; 8] = ["rx_bps", "tx_bps", "rx_pps", "tx_pps", "rx_errs_ps", "tx_errs_ps", "rx_drop_ps", "tx_drop_ps"];
const COUNTERS: [&str; 8] = ["rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errs", "tx_errs", "rx_drop", "tx_drop"];

#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Policy {
    min_baseline_samples: usize,
    spike_ratio_warn: f64,
    spike_ratio_crit: f64,
    drop_ratio_warn: f64,
    drop_ratio_crit: f64,
    zscore_warn: f64,
    zscore_crit: f64,
    error_rate_warn: f64,
    error_rate_crit: f64,
    drop_rate_warn: f64,
    drop_rate_crit: f64,
    flap_window_seconds: f64,
    flap_warn_count: usize,
    flap_crit_count: usize,
    cooldown_seconds: f64,
}
impl Default for Policy {
    fn default() -> Self {
        Self { min_baseline_samples: 6, spike_ratio_warn: 2.5, spike_ratio_crit: 5.0,
            drop_ratio_warn: 0.20, drop_ratio_crit: 0.05, zscore_warn: 2.5, zscore_crit: 4.0,
            error_rate_warn: 0.10, error_rate_crit: 1.0, drop_rate_warn: 0.10, drop_rate_crit: 1.0,
            flap_window_seconds: 30.0, flap_warn_count: 2, flap_crit_count: 4, cooldown_seconds: 10.0 }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    interval: f64,
    include: Vec<String>,
    exclude_loopback: bool,
    event_history: usize,
    rate_history: usize,
    baseline_window: usize,
    policy: Policy,
}
impl Default for Config {
    fn default() -> Self {
        Self { interval: 2.0, include: vec![], exclude_loopback: false, event_history: 1024,
            rate_history: 256, baseline_window: 256, policy: Policy::default() }
    }
}
impl Config {
    fn validate(&self) -> Result<(), String> {
        let p = &self.policy;
        if !(0.05..=3600.0).contains(&self.interval) ||
            [self.event_history, self.rate_history, self.baseline_window].iter().any(|n| !(1..=10000).contains(n)) ||
            p.min_baseline_samples < 2 || p.min_baseline_samples > self.baseline_window ||
            !(1.0..=p.spike_ratio_crit).contains(&p.spike_ratio_warn) ||
            !(0.0..=p.drop_ratio_warn).contains(&p.drop_ratio_crit) || p.drop_ratio_warn >= 1.0 ||
            !(0.0..=p.zscore_crit).contains(&p.zscore_warn) || p.zscore_warn == 0.0 ||
            !(0.0..=p.error_rate_crit).contains(&p.error_rate_warn) || p.error_rate_warn == 0.0 ||
            !(0.0..=p.drop_rate_crit).contains(&p.drop_rate_warn) || p.drop_rate_warn == 0.0 ||
            !(0.05..=86400.0).contains(&p.flap_window_seconds) || !(0.0..=86400.0).contains(&p.cooldown_seconds) ||
            p.flap_warn_count == 0 || p.flap_crit_count < p.flap_warn_count {
            return Err("invalid configuration thresholds or history limits".into());
        }
        Ok(())
    }
}
fn wall() -> f64 { SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64() }
fn read_text(name: &str, field: &str) -> Option<String> {
    fs::read_to_string(format!("/sys/class/net/{name}/{field}")).ok().map(|s| s.trim().to_owned())
}
fn read_number(name: &str, field: &str) -> Option<i64> { read_text(name, field)?.parse().ok() }
fn valid_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.chars().any(char::is_control)
}
fn parse_counters(text: &str) -> BTreeMap<String, [u64; 8]> {
    let mut result = BTreeMap::new();
    for line in text.lines() {
        let Some((name, data)) = line.rsplit_once(':') else { continue };
        let name = name.trim();
        if !valid_name(name) { continue; }
        let Ok(numbers) = data.split_whitespace().map(str::parse::<u64>).collect::<Result<Vec<_>, _>>() else { continue };
        if numbers.len() < 16 { continue; }
        result.insert(name.to_owned(), [numbers[0], numbers[8], numbers[1], numbers[9], numbers[2], numbers[10], numbers[3], numbers[11]]);
    }
    result
}
#[derive(Clone, Serialize)]
struct Sample {
    timestamp_wall: f64,
    timestamp_mono: f64,
    identity: Value,
    counters: BTreeMap<&'static str, u64>,
    #[serde(skip)]
    raw: [u64; 8],
}
fn collect(cfg: &Config, origin: Instant) -> io::Result<BTreeMap<String, Sample>> {
    let counters = parse_counters(&fs::read_to_string("/proc/net/dev")?);
    if counters.is_empty() { return Err(io::Error::other("no readable network counters")); }
    let ipv6 = fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
    let mut result = BTreeMap::new();
    for (name, raw) in counters {
        if (cfg.exclude_loopback && name == "lo") || (!cfg.include.is_empty() && !cfg.include.contains(&name)) { continue; }
        let addresses: Vec<String> = ipv6.lines().filter_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() != 6 || fields[5] != name { return None; }
            let address = u128::from_str_radix(fields[0], 16).ok()?;
            Some(std::net::Ipv6Addr::from(address).to_string())
        }).collect();
        let identity = json!({"name":name,"ifindex":read_number(&name,"ifindex"),"operstate":read_text(&name,"operstate").unwrap_or_else(||"unknown".into()),"carrier":read_number(&name,"carrier"),"mtu":read_number(&name,"mtu"),"speed":read_number(&name,"speed").filter(|v|*v>=0),"duplex":read_text(&name,"duplex"),"mac":read_text(&name,"address"),"ipv4":null,"ipv6":addresses});
        result.insert(name, Sample { timestamp_wall: wall(), timestamp_mono: origin.elapsed().as_secs_f64(), identity, counters: COUNTERS.into_iter().zip(raw).collect(), raw });
    }
    Ok(result)
}
#[derive(Clone)]
struct Rates { values: [f64;8], elapsed: f64, reset: bool }
impl Rates {
    fn json(&self) -> Value {
        let mut v = json!(METRICS.into_iter().zip(self.values).collect::<BTreeMap<_,_>>());
        v["elapsed"] = json!(self.elapsed); v["counter_reset"] = json!(self.reset); v
    }
}
fn rates(a: &Sample, b: &Sample) -> Rates {
    let elapsed = b.timestamp_mono - a.timestamp_mono;
    let reset = a.identity["ifindex"] != b.identity["ifindex"] || (0..8).any(|i| b.raw[i] < a.raw[i]);
    let mut values = [0.0;8];
    if !reset && elapsed > 0.0 { for (i, v) in values.iter_mut().enumerate() { *v = (b.raw[i]-a.raw[i]) as f64 / elapsed; } }
    Rates { values, elapsed, reset }
}
#[derive(Default, Clone, Serialize)]
struct Stats { samples: usize, mean: f64, stdev: f64, minimum: f64, maximum: f64 }
fn statistics(values: impl Iterator<Item=f64>) -> Stats {
    let mut s = Stats::default(); let mut m2 = 0.0;
    for value in values {
        s.samples += 1;
        if s.samples == 1 { s.minimum = value; s.maximum = value; }
        s.minimum = s.minimum.min(value); s.maximum = s.maximum.max(value);
        let delta = value - s.mean; s.mean += delta / s.samples as f64; m2 += delta * (value-s.mean);
    }
    if s.samples > 1 { s.stdev = (m2 / (s.samples-1) as f64).max(0.0).sqrt(); }
    s
}
fn bounded<T>(queue: &mut VecDeque<T>, value: T, max: usize) { queue.push_back(value); while queue.len()>max { queue.pop_front(); } }
#[derive(Default)]
struct Interface {
    latest: Option<Sample>, previous: Option<Sample>, rates: Option<Rates>,
    baseline: VecDeque<[f64;8]>, recent: VecDeque<Value>, events: VecDeque<Value>,
    flaps: VecDeque<f64>, last_change: Option<f64>, cooldown: BTreeMap<String,(f64,bool)>,
}
impl Interface {
    fn stats(&self, i: usize) -> Stats { statistics(self.baseline.iter().map(|v|v[i])) }
    fn snapshot(&self, name: &str) -> Value {
        let baseline: BTreeMap<_,_> = METRICS.iter().enumerate().map(|(i,m)|(*m,self.stats(i))).collect();
        json!({"iface":name,"latest":self.latest,"previous":self.previous,"rates":self.rates.as_ref().map(Rates::json),"baseline":baseline,"events":self.events,"recent_rates":self.recent,"last_state_change":self.last_change,"flap_count":self.flaps.len()})
    }
}
struct State { cfg: Config, origin: Instant, started: f64, last: Option<f64>, last_wall: Option<f64>, cycles: u64, total: u64, interfaces: BTreeMap<String,Interface>, events: VecDeque<Value> }
impl State {
    fn new(cfg: Config) -> Self { Self { cfg, origin:Instant::now(), started:wall(), last:None,last_wall:None,cycles:0,total:0,interfaces:BTreeMap::new(),events:VecDeque::new() } }
    fn update(&mut self, samples: BTreeMap<String,Sample>) {
        self.interfaces.retain(|name,_|samples.contains_key(name));
        for (name, sample) in samples {
            let iface = self.interfaces.entry(name.clone()).or_default();
            let now = sample.timestamp_mono;
            let p = &self.cfg.policy;
            while iface.flaps.front().is_some_and(|t|now-*t>p.flap_window_seconds) { iface.flaps.pop_front(); }
            if let Some(old) = iface.latest.as_ref() {
                if old.identity["operstate"] != sample.identity["operstate"] { iface.last_change=Some(now); bounded(&mut iface.flaps,now,10000); }
                let r = rates(old,&sample);
                if r.reset { iface.baseline.clear(); iface.recent.clear(); iface.cooldown.clear(); iface.flaps.clear(); }
                if !r.reset && r.elapsed>0.0 {
                    let mut detected=false;
                    for i in 0..9 {
                        let (metric, value, s) = if i==8 { ("operstate",iface.flaps.len() as f64,Stats::default()) } else { (METRICS[i],r.values[i],iface.stats(i)) };
                        let ratio = if s.mean>0.0 {Some(value/s.mean)} else {None};
                        let z = if s.stdev>0.0 {(value-s.mean)/s.stdev} else {0.0};
                        let mut category=""; let mut critical=false;
                        if i<4 && s.samples>=p.min_baseline_samples {
                            let q=ratio.unwrap_or(if value>0.0 {f64::INFINITY} else {1.0});
                            if q>=p.spike_ratio_warn || z>=p.zscore_warn {category="spike";critical=q>=p.spike_ratio_crit||z>=p.zscore_crit;}
                            else if s.mean>0.0 && q<=p.drop_ratio_warn {category="drop";critical=q<=p.drop_ratio_crit;}
                        } else if (4..8).contains(&i) {
                            let (w,c,k)=if i<6 {(p.error_rate_warn,p.error_rate_crit,"errors")}else{(p.drop_rate_warn,p.drop_rate_crit,"drops")};
                            if value>=w {category=k;critical=value>=c;}
                        } else if i==8 && iface.flaps.len()>=p.flap_warn_count {category="flap";critical=iface.flaps.len()>=p.flap_crit_count;}
                        if category.is_empty() {continue;}
                        detected=true;
                        let key=format!("{category}:{metric}");
                        if iface.cooldown.get(&key).is_some_and(|(t,c)|now-*t<p.cooldown_seconds && (!critical||*c)) {continue;}
                        iface.cooldown.insert(key,(now,critical)); self.total+=1;
                        let event=json!({"event_id":self.total,"ts_wall":sample.timestamp_wall,"ts_mono":now,"iface":name,"severity":if critical{"critical"}else{"warning"},"category":category,"metric":metric,"message":format!("{metric}: {category} on {name}"),"value":value,"baseline_mean":s.mean,"baseline_stdev":s.stdev,"zscore":z,"ratio":ratio,"tags":[category]});
                        bounded(&mut iface.events,event.clone(),self.cfg.event_history); bounded(&mut self.events,event,self.cfg.event_history);
                    }
                    if !detected {bounded(&mut iface.baseline,r.values,self.cfg.baseline_window);}
                    bounded(&mut iface.recent,r.json(),self.cfg.rate_history);
                }
                iface.rates=Some(r);
            }
            iface.previous=iface.latest.replace(sample);
        }
        self.cycles+=1; self.last=Some(self.origin.elapsed().as_secs_f64()); self.last_wall=Some(wall());
    }
    fn snapshot(&self)->Value {
        let interfaces:BTreeMap<_,_>=self.interfaces.iter().map(|(n,i)|(n,i.snapshot(n))).collect();
        json!({"app":"dune-rust","version":"1.0.0","started_wall":self.started,"uptime":self.origin.elapsed().as_secs_f64(),"cycles":self.cycles,"interfaces":interfaces,"events_total":self.total,"last_tick_wall":self.last_wall})
    }
}

fn response(state: &State, target: &str) -> (u16, &'static str, String) {
    let (path, query)=target.split_once('?').unwrap_or((target,""));
    let params:BTreeMap<_,_>=query.split('&').filter_map(|s|s.split_once('=')).collect();
    let mut code=200;
    let value=match path {
        "/"=>json!({"app":"dune-rust","version":"1.0.0","endpoints":["/health","/prometheus","/v1/status","/v1/interfaces","/v1/interfaces/{iface}","/v1/events","/v1/config"]}),
        "/health"=>{let healthy=state.last.is_some_and(|t|state.origin.elapsed().as_secs_f64()-t<(3.0*state.cfg.interval).max(5.0));if !healthy{code=503;}json!({"status":if healthy{"ok"}else{"stale"},"time":wall()})},
        "/v1/status"=>state.snapshot(),
        "/v1/config"=>json!(state.cfg),
        "/v1/interfaces"=>json!({"interfaces":state.interfaces.keys().collect::<Vec<_>>(),"count":state.interfaces.len()}),
        "/v1/events"=>{
            let limit=params.get("limit").copied().unwrap_or("100").parse::<usize>();
            match limit {Ok(n) if (1..=5000).contains(&n)=>json!({"events":state.events.iter().rev().filter(|e|params.get("iface").is_none_or(|v|e["iface"].as_str()==Some(*v))&&params.get("severity").is_none_or(|v|e["severity"].as_str()==Some(*v))).take(n).collect::<Vec<_>>() }),_=>{code=400;json!({"error":"invalid limit"})}}
        },
        "/prometheus"=>{
            let mut out=format!("# TYPE dune_events_total counter\ndune_events_total {}\n",state.total);
            for (name,iface) in &state.interfaces {if let Some(r)=&iface.rates {if !r.reset && r.elapsed>0.0 {out+=&format!("dune_rx_bytes_per_second{{interface={:?}}} {}\ndune_tx_bytes_per_second{{interface={:?}}} {}\n",name,r.values[0],name,r.values[1]);}}}
            return (200,"text/plain; version=0.0.4",out);
        },
        _=>{if let Some(name)=path.strip_prefix("/v1/interfaces/") {if let Some(i)=state.interfaces.get(name){i.snapshot(name)}else{code=404;json!({"error":"interface not found","iface":name})}}else{code=404;json!({"error":"not found"})}}
    };
    (code,"application/json",value.to_string())
}
fn send(stream:&mut TcpStream,code:u16,kind:&str,body:&str)->io::Result<()> {
    let reason=match code{200=>"OK",400=>"Bad Request",404=>"Not Found",405=>"Method Not Allowed",503=>"Service Unavailable",_=>"Error"};
    write!(stream,"HTTP/1.1 {code} {reason}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n{body}",body.len(),if code==405{"Allow: GET\r\n"}else{""})
}
fn handle(mut stream:TcpStream,state:Arc<Mutex<State>>)->io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let deadline=Instant::now()+Duration::from_secs(5);
    let mut request=Vec::new(); let mut chunk=[0;1024];
    while !request.windows(4).any(|w|w==b"\r\n\r\n") {
        if request.len()>=16384 || Instant::now()>deadline{return send(&mut stream,400,"application/json","{\"error\":\"invalid header\"}");}
        let n=stream.read(&mut chunk)?;if n==0{return Ok(());}request.extend_from_slice(&chunk[..n]);
    }
    let text=String::from_utf8_lossy(&request);
    let parts:Vec<_>=text.lines().next().unwrap_or("").split_whitespace().collect();
    if parts.len()!=3{return send(&mut stream,400,"application/json","{}");}
    if parts[0]!="GET"{return send(&mut stream,405,"application/json","{\"error\":\"method not allowed\"}");}
    let (code,kind,body)={let guard=state.lock().map_err(|_|io::Error::other("state poisoned"))?;response(&guard,parts[1])};
    send(&mut stream,code,kind,&body)
}
fn human(v:f64)->String {let mut n=v;for unit in ["B/s","KiB/s","MiB/s","GiB/s"]{if n<1024.0||unit=="GiB/s"{return format!("{n:8.2} {unit}");}n/=1024.0;}unreachable!()}
fn render(state:&State,color:bool){
    let (sand,moon,reset)=if color{("\x1b[38;5;180m","\x1b[38;5;153m","\x1b[0m")}else{("","","")};
    if color{print!("\x1b[2J\x1b[H");}
    println!("{sand}╔════════════════════════════════════════════════════════════╗\n║                  D U N E  /  R U S T                       ║\n╚════════════════════════════════════════════════════════════╝{reset}");
    println!("{moon}NETWORK ANOMALY OBSERVATORY{reset}  cycles: {}  events: {}",state.cycles,state.total);
    for (name,i) in &state.interfaces {
        println!("\n{sand}◆ {name}{reset}  {}  baseline: {}",i.latest.as_ref().and_then(|s|s.identity["operstate"].as_str()).unwrap_or("unknown"),i.baseline.len());
        if let Some(r)=&i.rates {for (idx,label) in [(0,"RX"),(1,"TX")] {let peak=i.stats(idx).maximum.max(r.values[idx]).max(1.0);let width=(24.0*r.values[idx]/peak).clamp(0.0,24.0) as usize;println!("  {label} {moon}{}{}{reset} {}","█".repeat(width),"░".repeat(24-width),human(r.values[idx]));}if r.reset{println!("  counter reset — baseline cleared");}}
    }
    for e in state.events.iter().rev().take(5){println!("  {} · {}",e["severity"],e["message"]);}
    let _=io::stdout().flush();
}
fn run()->Result<(),Box<dyn std::error::Error>> {
    let args:Vec<String>=std::env::args().skip(1).collect();
    if args.iter().any(|a|a=="--help"||a=="-h"){println!("dune-rust [--config FILE] [--host IP] [--port N] [--interval SEC] [--include LIST] [--exclude-loopback] [--event-history N] [--rate-history N] [--baseline-window N] [--quiet] [--console-interval SEC] [--once]");return Ok(());}
    let mut cfg=Config::default();
    if let Some(pos)=args.iter().position(|a|a=="--config"){cfg=serde_json::from_str(&fs::read_to_string(args.get(pos+1).ok_or("missing config path")?)?)?;}
    let mut host="127.0.0.1".to_owned();let mut port=8080u16;let mut quiet=false;let mut once=false;let mut console_interval=2.0f64;
    let mut it=args.iter();while let Some(arg)=it.next(){match arg.as_str(){
        "--quiet"=>quiet=true,"--once"=>once=true,"--exclude-loopback"=>cfg.exclude_loopback=true,
        "--config"=>{it.next().ok_or("missing config")?;},
        "--host"=>host=it.next().ok_or("missing host")?.clone(),"--port"=>port=it.next().ok_or("missing port")?.parse()?,
        "--interval"=>cfg.interval=it.next().ok_or("missing interval")?.parse()?,"--console-interval"=>console_interval=it.next().ok_or("missing console interval")?.parse()?,
        "--include"=>cfg.include=it.next().ok_or("missing include")?.split(',').map(str::trim).filter(|s|!s.is_empty()).map(str::to_owned).collect(),
        "--event-history"=>cfg.event_history=it.next().ok_or("missing event history")?.parse()?,"--rate-history"=>cfg.rate_history=it.next().ok_or("missing rate history")?.parse()?,"--baseline-window"=>cfg.baseline_window=it.next().ok_or("missing baseline window")?.parse()?,
        _=>return Err(format!("unknown argument {arg}").into())}}
    cfg.validate()?;if port==0||!(0.05..=3600.0).contains(&console_interval){return Err("invalid port or console interval".into());}
    let mut initial=State::new(cfg.clone());let samples=collect(&cfg,initial.origin)?;initial.update(samples);
    if once{thread::sleep(Duration::from_secs_f64(cfg.interval));let second=collect(&cfg,initial.origin)?;initial.update(second);println!("{}",serde_json::to_string_pretty(&initial.snapshot())?);return Ok(());}
    let listener=TcpListener::bind((host.as_str(),port))?;eprintln!("Dune API listening on {}",listener.local_addr()?);
    let origin=initial.origin;let state=Arc::new(Mutex::new(initial));let worker=Arc::clone(&state);
    thread::spawn(move||loop{thread::sleep(Duration::from_secs_f64(cfg.interval));match collect(&cfg,origin){Ok(samples)=>{if let Ok(mut s)=worker.lock(){s.update(samples);}else{break;}},Err(e)=>eprintln!("sampling error: {e}")}});
    if !quiet{let console=Arc::clone(&state);thread::spawn(move||loop{if let Ok(s)=console.lock(){render(&s,io::stdout().is_terminal()&&std::env::var_os("NO_COLOR").is_none());}else{break;}thread::sleep(Duration::from_secs_f64(console_interval));});}
    let active=Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming(){let mut stream=incoming?;if active.fetch_add(1,Ordering::AcqRel)>=32{active.fetch_sub(1,Ordering::AcqRel);let _=stream.set_write_timeout(Some(Duration::from_secs(1)));let _=send(&mut stream,503,"application/json","{}");continue;}let count=Arc::clone(&active);let shared=Arc::clone(&state);thread::spawn(move||{struct Slot(Arc<AtomicUsize>);impl Drop for Slot{fn drop(&mut self){self.0.fetch_sub(1,Ordering::AcqRel);}}let _slot=Slot(count);let _=handle(stream,shared);});}
    Ok(())
}
fn main(){if let Err(e)=run(){eprintln!("dune: {e}");std::process::exit(1);}}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn proc_columns(){let p=parse_counters("eth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16");assert_eq!(p["eth0"],[1,9,2,10,3,11,4,12]);}
    #[test] fn malformed(){assert!(parse_counters("eth0: 1 x").is_empty());}
    #[test] fn welford(){let s=statistics([1.0,2.0,3.0].into_iter());assert_eq!(s.mean,2.0);assert_eq!(s.stdev,1.0);}
    #[test] fn bounded_history(){let mut q=VecDeque::new();for i in 0..5{bounded(&mut q,i,2);}assert_eq!(q.into_iter().collect::<Vec<_>>(),vec![3,4]);}
    fn sample(t:f64,n:u64)->Sample{Sample{timestamp_wall:t,timestamp_mono:t,identity:json!({"ifindex":1,"operstate":"up"}),counters:BTreeMap::new(),raw:[n;8]}}
    #[test] fn counter_reset(){assert!(rates(&sample(1.0,10),&sample(2.0,1)).reset);}
    #[test] fn elapsed_rate(){assert_eq!(rates(&sample(1.0,10),&sample(3.0,20)).values[0],5.0);}
    #[test] fn config_default(){assert!(Config::default().validate().is_ok());}
    #[test] fn health_before_sample(){assert_eq!(response(&State::new(Config::default()),"/health").0,503);}
    #[test] fn invalid_limit(){assert_eq!(response(&State::new(Config::default()),"/v1/events?limit=0").0,400);}
    #[test] fn unknown_interface(){assert_eq!(response(&State::new(Config::default()),"/v1/interfaces/nope").0,404);}
}
