use sigmaos_dns_manager::{DnsManager, DnsTransport};
use std::path::PathBuf;
use std::process;

fn state_path() -> PathBuf {
    dirs::state_dir()
        .map(|p| p.join("sigmaos/dns-manager.json"))
        .unwrap_or_else(|| PathBuf::from("/var/lib/sigmaos/dns-manager.json"))
}

fn parse_transport(s: &str) -> Option<DnsTransport> {
    match s {
        "plain" => Some(DnsTransport::Plain),
        "dot" => Some(DnsTransport::Dot),
        "doh" => Some(DnsTransport::Doh),
        "doq" => Some(DnsTransport::Doq),
        _ => None,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <command> [args]", args[0]);
        eprintln!("Commands:");
        eprintln!("  servers                List upstream servers");
        eprintln!("  add-server <addr> <plain|dot|doh|doq>  Add server");
        eprintln!("  remove-server <addr>   Remove server");
        eprintln!("  resolve <name> <type>  Resolve via cache then upstream");
        eprintln!("  cache <name> <type> <ttl> <data...>  Insert cache entry");
        eprintln!("  flush                   Flush cache");
        eprintln!("  search-domain <domain>  Add search domain");
        eprintln!("  stats                   Show cache statistics");
        eprintln!("  path                    Show state path");
        process::exit(1);
    }

    let mut mgr = DnsManager::new(state_path())?;

    match args[1].as_str() {
        "servers" => {
            for s in mgr.list_servers() {
                println!(
                    "{} [{}] pri={} enabled={} dnssec={} queries={} fails={} latency={:?}",
                    s.address,
                    s.transport.as_str(),
                    s.priority,
                    s.enabled,
                    s.dnssec,
                    s.query_count,
                    s.failure_count,
                    s.avg_latency_ms
                );
            }
        }
        "add-server" => {
            if args.len() < 4 {
                eprintln!("Usage: {} add-server <addr> <plain|dot|doh|doq>", args[0]);
                process::exit(1);
            }
            let transport = parse_transport(&args[3]).unwrap_or(DnsTransport::Plain);
            mgr.add_server(&args[2], transport)?;
            mgr.save()?;
            println!("Server added");
        }
        "remove-server" => {
            if args.len() < 3 {
                eprintln!("Usage: {} remove-server <addr>", args[0]);
                process::exit(1);
            }
            if mgr.remove_server(&args[2]) {
                mgr.save()?;
                println!("Server removed");
            } else {
                eprintln!("Server not found");
                process::exit(1);
            }
        }
        "resolve" => {
            if args.len() < 4 {
                eprintln!("Usage: {} resolve <name> <type>", args[0]);
                process::exit(1);
            }
            match mgr.resolve(&args[2], &args[3]) {
                Some(data) => {
                    for d in data {
                        println!("{}", d);
                    }
                }
                None => {
                    println!("(no answer)");
                }
            }
        }
        "cache" => {
            if args.len() < 6 {
                eprintln!("Usage: {} cache <name> <type> <ttl> <data...>", args[0]);
                process::exit(1);
            }
            let ttl: u64 = args[4].parse()?;
            let data: Vec<String> = args[5..].to_vec();
            mgr.config.cache_response(&args[2], &args[3], data, ttl);
            mgr.save()?;
            println!("Cached");
        }
        "flush" => {
            mgr.config.flush_cache();
            mgr.save()?;
            println!("Cache flushed");
        }
        "search-domain" => {
            if args.len() < 3 {
                eprintln!("Usage: {} search-domain <domain>", args[0]);
                process::exit(1);
            }
            mgr.config.add_search_domain(&args[2])?;
            mgr.save()?;
            println!("Search domain added");
        }
        "stats" => {
            println!("DNS Statistics:");
            println!("  Servers: {}", mgr.config.servers.len());
            println!("  Cache entries: {}", mgr.config.cache.len());
            println!("  Cache hits: {}", mgr.config.cache_hits);
            println!("  Cache misses: {}", mgr.config.cache_misses);
            println!("  Hit ratio: {:.1}%", mgr.config.cache_hit_ratio());
            println!("  Search domains: {}", mgr.config.search_domains.len());
            println!("  DNSSEC: {}", mgr.config.dnssec_enabled);
        }
        "path" => println!("{}", state_path().display()),
        _ => {
            eprintln!("Unknown command: {}", args[1]);
            process::exit(1);
        }
    }
    Ok(())
}
