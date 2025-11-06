import os
import json
import shutil
from modules.keygen import genkeys, preshared
from jinja2 import Environment, FileSystemLoader, Template

OUTPUT_FOLDER = 'output'

def clean_output_dir() -> None:
    try:
        shutil.rmtree(OUTPUT_FOLDER)
    except Exception as e:
        pass

def load_config() -> dict:
    try:
        with open('config.json', 'r') as file:
            return json.load(file)
    except Exception as e:
        print(f"config.json: {e}\nExiting...")
        exit(1)

def load_keys() -> dict:
    keys = None
    try:
        with open('keys.json', 'r') as file:
            keys = json.load(file)
    except Exception as e:
        print(f"keys.json: {e}\nCreating new keys.json...")
        keys = {}
    finally:
        return keys

def migrate(config: dict, keys: dict):
    """ This function modifies keys via reference """
    # check for changes in site ids
    config_ids = set(site["id"] for site in config["sites"])
    key_ids = set(int(key) for key in keys.keys())
    if config_ids == key_ids:
        return
    
    new_ids = config_ids - key_ids
    for i in new_ids:
        print(f"Generating keys for new site {i}")
        keys[str(i)] = {
            "v4": genkeys(),
            "v6": genkeys()
        }

    deleted_ids = key_ids - config_ids
    for i in deleted_ids:
        print(f"Deleting keys for old site {i}")
        del keys[str(i)]
        

def calc_preshared_keys(config: dict, keys: dict):
    """ This function modifies keys via reference """
    config_ids = set(site["id"] for site in config["sites"])
    for i, (_, value) in enumerate(keys.items()):
        # Double the target length
        target_length = (len(config_ids) * 2 - i - 1)  
        
        if not value.get("preshared_key"):
            value["preshared_key"] = [preshared()] * target_length
            continue

        # too little -> append
        if len(value.get("preshared_key")) < target_length:
            for j in range(target_length - len(value.get("preshared_key"))):
                value["preshared_key"].append(preshared())
        # too much -> truncate
        elif len(value.get("preshared_key")) > target_length:
            value["preshared_key"] = value["preshared_key"][:target_length]

def save_keys(keys) -> None:
    with open('keys.json', 'w', encoding='utf-8') as file:
        json.dump(keys, file, indent=2)

def write_conf(site: dict, peer: dict, ip_version: str, content: str):
    # output configs
    output_directory = f"output/{site['name']}"
    output_file = f"{output_directory}/wg{site['id']}.{peer['id']}_{ip_version}.conf"
    os.makedirs(output_directory, exist_ok=True)
    with open(output_file, mode="w", encoding="utf-8") as message:
        message.write(content)
        print(f"... wrote {output_file}")

def generate_conf(
    environment: Environment,
    template: Template,
    config: dict, 
    keys: dict, 
    site: dict, 
    peer: dict, 
    ip_version: str,
    count: int,
):
    # same site/peer
    if site is peer:
        return

    # skip unsupported ip_version
    if peer.get("ip_version", "ds") != "ds" and peer.get("ip_version", "ds") != ip_version:
        return

    # generate matching pair of preshared-keys and ports
    offset = len(config["sites"])
    port = site.get("port", config["port"])
    if site['id'] < peer['id']:
        peer_port = port + site['id'] + (offset - 1 if ip_version == "v6" else 0)
        preshared_key = keys[str(site["id"])]["preshared_key"][peer['id'] - site['id'] - 1 + (offset if ip_version == "v6" else 0)]
    else:
        peer_port = port + site['id'] - 1 + (offset - 1 if ip_version == "v6" else 0)
        preshared_key = keys[str(peer["id"])]["preshared_key"][site['id'] - peer['id'] - 1 + (offset if ip_version == "v6" else 0)]
        
    listen_port = port + count
    count += 1
        
    # first render
    content = template.render(
        interface_name = f"wg{site['id']}.{peer['id']}_{ip_version}",
        private_key = keys[str(site["id"])][ip_version]["private_key"],
        peer_ip = peer.get("local", f"10.201.{peer['id']}.0"),
        peer_ip_v6 = peer.get("local_v6", f"fdac:c9:{peer['id']:x}::"),
        site_subnet = f"10.201.{site['id']}.",
        preup = site.get("preup", None),
        postup = site.get("postup", None),
        predown = site.get("predown", None),
        postdown = site.get("postdown", None),
        listen_port = listen_port,
        mtu = min(peer.get("mtu", float('inf')), site.get("mtu", float('inf')), config["mtu"]) - (20 if ip_version == "v6" else 0),
        peer_name = peer["name"],
        peer_public = keys[str(peer["id"])][ip_version]["public_key"],
        preshared_key = preshared_key,
        site_endpoint = site.get("endpoint", None) and ip_version + "." + site.get("endpoint", None),
        peer_endpoint = peer.get("endpoint", None) and ip_version + "." + peer.get("endpoint", None),
        peer_port = peer_port,
        keep_alive = min(peer.get("keepalive", float('inf')), site.get("keepalive", float('inf')), config["keepalive"]),
        interface_custom = site.get("interface_custom", None),
        peer_custom = site.get("peer_custom", None),
        ip_version = ip_version
    ).strip()
        
    intermediate = environment.from_string(content)
    
    # second render for post rules
    content = intermediate.render(
        listen_port=listen_port,
        interface_name=f"wg{site['id']}.{peer['id']}_{ip_version}",
        interface_mss=min(peer.get("mtu", float('inf')), site.get("mtu", float('inf')), config["mtu"]) - 60 # ipv6 header size
    ).strip()
        
    write_conf(site, peer, ip_version, content)

def main():
    clean_output_dir()

    config = load_config()
    keys = load_keys()

    migrate(config, keys)
    calc_preshared_keys(config, keys)
    save_keys(keys)

    # generate the wg.conf files
    environment = Environment(loader=FileSystemLoader("templates/"))
    template = environment.get_template("wireguard.tmpl")

    for site in config["sites"]:
        print(f"Generating configuration files for {site['name']}")
        count = 0
            
        ip_versions = None
        match site.get("ip_version", "ds"):
            case "v4":
                ip_versions = ["v4"]
            case "v6":
                ip_versions = ["v6"]
            case "ds":
                ip_versions = ["v4", "v6"]
                
        for ip_version in ip_versions:
            for peer in config["sites"]:
                generate_conf(environment, template, config, keys, site, peer, ip_version, count)

if __name__ == "__main__":
    main()
        