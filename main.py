from scapy.all import *
from datetime import datetime
import csv, os

def load_oui_table(path='oui.csv'):
    table = {}
    with open(path, mode='r', newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)

        for row in reader:
            table[row['Assignment']] = row['Organization Name']

    return table

oui_table = load_oui_table()

def get_oui(oui):
    match oui[1]:
        case 'A':
            return '(Local) Extended Local'
        case 'E':
            return '(Local) Standard Assigned'
        case '2':
            return '(Local) Administratively Assigned'
        case '6':
            return '(Local) Reserved'
    
    if oui in oui_table:
        return oui_table[oui]

    return 'Unknown'

probe_record_dict = {}

def add_probe_record(mac, oui_vendor, capabilities, first_seen):
    probe_record_dict[mac] = {
        "oui_vendor": oui_vendor,
        "first_seen": first_seen,
        "last_seen": None,
        "ssids_probed": [],
        "probe_count": 0,
        "sequence_numbers_seen": [],
        "rssi_samples": [],
        "capabilities": {
            "ht": capabilities["ht"],
            "vht": capabilities["vht"],
            "rates": capabilities["rates"]
        }
    }

def update_probe_record(mac, ssid, rssi, seq_num, last_seen):
    record = probe_record_dict[mac]

    if ssid and ssid not in record['ssids_probed']:
        record['ssids_probed'].append(ssid)

    if seq_num not in record['sequence_numbers_seen']:
        record['sequence_numbers_seen'].append(seq_num)
        record['probe_count'] += 1

    record['rssi_samples'].append(rssi)
    record['last_seen'] = last_seen

def save_records(filename="probe-records.json"):
    existing_records = {}
    if os.path.exists(filename):
        with open(filename, "r", encoding="utf-8") as f:
            existing_records = json.load(f)

    for mac, data in probe_record_dict.items():
        if mac not in existing_records:
            existing_records[mac] = data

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
        mac = pkt.addr2
        oui_vendor = get_oui(mac.replace(':', '').upper()[:6])
        time = datetime.now().strftime('%H:%M:%S')
        ssid = pkt.info.decode(errors="replace")
        seq_num = pkt.getlayer(Dot11).SC >> 4

        rssi = None
        if pkt.haslayer(RadioTap):
            rssi = getattr(pkt.getlayer(RadioTap), "dBm_AntSignal", None)

        if mac not in probe_record_dict:
            add_probe_record(mac, oui_vendor, get_capabilities(pkt), first_seen=time)

        update_probe_record(mac, ssid, rssi, seq_num, last_seen=time)

sniff(iface="wlp0s20u3", prn=handle_packet, store=False)
save_records("probe-records.json")