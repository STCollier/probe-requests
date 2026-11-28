from scapy.all import sniff, Dot11ProbeReq, RadioTap
from datetime import datetime
import csv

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
            "ht": capabilities.ht,
            "vht": capabilities.vht,
            "rates": capabilities.rates
        }
    }

def update_probe_record(mac, ssid, rssi, seq_num, last_seen):
    record = probe_record_dict[mac]

    # only add the SSID if it's not already logged for this device
    if ssid and ssid not in record['ssids_probed']:
        record['ssids_probed'].append(ssid)

    # only count as a new probe if this exact sequence number hasn't been seen
    if seq_num not in record['sequence_numbers_seen']:
        record['sequence_numbers_seen'].append(seq_num)
        record['probe_count'] += 1

    # every packet gets a signal sample, duplicates are fine/expected
    record['rssi_samples'].append(rssi)

    record['last_seen'] = last_seen

def get_capabilities(pkt):
    ht = False
    vht = False
    rates = None

    elt = pkt.getlayer(Dot11Elt)
    while elt:
        if elt.ID == 45:       # HT Capabilities
            ht = True
        elif elt.ID == 191:    # VHT Capabilities
            vht = True
        elif elt.ID == 1:      # Supported Rates
            rates = elt.info.hex()
        elt = elt.payload.getlayer(Dot11Elt)

    return {"ht": ht, "vht": vht, "rates": rates}

def handle_packet(pkt):
    if pkt.haslayer(Dot11ProbeReq):
        mac = pkt.addr2
        oui_vendor = get_oui(mac.replace(':', '').upper()[:6])
        time = datetime.now().strftime('%H:%M:%S')
        ssid = pkt.info.decode(errors="replace")

        rssi = None
        if pkt.haslayer(RadioTap):
            rssi = getattr(pkt.getlayer(RadioTap), "dBm_AntSignal", None)

        if mac not in probe_record_dict:
            add_probe_record(mac, oui_vendor, get_capabilities(pkt), first_seen=time)

        update_probe_record(mac, ssid, rssi, seq_num, last_seen=time)

sniff(iface="wlp0s20u3", prn=handle_packet, store=False)

print()