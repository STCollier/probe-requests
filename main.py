from scapy.all import *
from datetime import datetime
import csv, os, sys

def load_oui_table(path='oui.csv'):
    table = {}
    with open(path, mode='r', newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)

        for row in reader:
            table[row['Assignment']] = row['Organization Name']

    return table

oui_table = load_oui_table()

def get_oui(oui):
    if oui[1].upper() in 'AE26':
        return 'Randomized'
    
    if oui in oui_table:
        return oui_table[oui]

    return 'Unknown'

probe_record_dict = {}

def add_probe_record(mac, oui_vendor, capabilities, frequency, first_seen):
    probe_record_dict[mac] = {
        "oui_vendor": oui_vendor,
        "first_seen": first_seen,
        "last_seen": None,
        "ssids_probed": [],
        "probe_count": 0,
        "broadcast_probe_count": 0,
        "sequence_numbers": [],
        "rssi_samples": [],
        "frequency": frequency,
        "capabilities": {
            "ht": capabilities["ht"],
            "vht": capabilities["vht"],
            "rates": capabilities["rates"]
        }
    }

def update_probe_record(mac, ssid, rssi, seq_num, last_seen):
    record = probe_record_dict[mac]

    if ssid:
        if ssid not in record['ssids_probed']:
            record['ssids_probed'].append(ssid)
    else:
        record['broadcast_probe_count'] += 1

    if seq_num not in record['sequence_numbers']:
        record['sequence_numbers'].append(seq_num)
        record['probe_count'] += 1

    record['rssi_samples'].append(rssi)
    record['last_seen'] = last_seen

def save_records(filename="probe-records.json"):
    existing_records = {}

    if os.path.exists(filename):
        with open(filename, "r", encoding="utf-8") as f:
            existing_records = json.load(f)

    removed_macs = []

    for mac, data in probe_record_dict.items():
        if mac not in existing_records:
            existing_records[mac] = data

        if data['first_seen'] == data['last_seen']:
            removed_macs.append(mac)

    for mac in removed_macs:
        del probe_record_dict[mac]

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(existing_records, f, indent=4)

def get_capabilities(pkt):
    ht = False
    vht = False
    rates = None

    elt = pkt.getlayer(Dot11Elt)
    while elt:
        if elt.ID == 45: # HT
            ht = True
        elif elt.ID == 191: # VHT
            vht = True
        elif elt.ID == 1: # Rates
            rates = elt.info.hex()
        elt = elt.payload.getlayer(Dot11Elt)

    return {"ht": ht, "vht": vht, "rates": rates}

def handle_packet(pkt):
    if pkt.haslayer(Dot11ProbeReq):
        mac = pkt.addr2.upper()
        oui_vendor = get_oui(mac.replace(':', '').upper()[:6])
        time = datetime.now().strftime('%H:%M:%S')
        ssid = pkt.info.decode(errors="replace")
        seq_num = pkt.getlayer(Dot11).SC >> 4

        rssi = None
        freq = None
        if pkt.haslayer(RadioTap):
            rt = pkt.getlayer(RadioTap)

            rssi = getattr(rt, "dBm_AntSignal", None)
            freq = getattr(rt, "ChannelFrequency", None)

        if mac not in probe_record_dict:
            add_probe_record(mac, oui_vendor, get_capabilities(pkt), freq, first_seen=time)

        update_probe_record(mac, ssid, rssi, seq_num, last_seen=time)

def json_filename(value):
    if not value.lower().endswith(".json"):
        raise argparse.ArgumentTypeError("filename must end with .json")

    return value

def parse_args():
    p = argparse.ArgumentParser(description="Log probe requests")
    p.add_argument("filename", type=json_filename, help="output file for saved records")
    p.add_argument("-i", "--interface", default="wlp0s20u3", help="network interface to sniff (default: %(default)s)")
    p.add_argument("-c", "--count", type=int, default=0, help="stop after N packets")
    p.add_argument("-t", "--timeout", type=int, default=None, help="stop after N seconds")
    return p.parse_args()

def main():
    args = parse_args()

    if os.geteuid() != 0:
        sys.exit("Packet capture requires root. Try: sudo python main.py ...")

    try:
        sniff(
            iface=args.interface,
            prn=handle_packet,
            store=False,
            count=args.count,
            timeout=args.timeout,
        )
    except KeyboardInterrupt:
        print("\nStopping capture...")
    except OSError as e:
        sys.exit(f"Could not sniff on {args.interface}: {e}")
    finally:
        save_records(args.filename)
        print(f"Records saved to {args.filename}")


if __name__ == "__main__":
    main()