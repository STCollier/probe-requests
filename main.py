from scapy.all import sniff, Dot11ProbeReq, RadioTap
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
    if oui in oui_table:
        return oui_table[oui]

    match oui[1]:
        case 'A':
            return '(Local) Extended Local'
        case 'E':
            return '(Local) Standard Assigned'
        case '2':
            return '(Local) Administratively Assigned'
        case '6':
            return '(Local) Reserved'
        case _:
            return 'Unknown MAC'


def handle_packet(pkt):
    if pkt.haslayer(Dot11ProbeReq):
        mac = pkt.addr2
        ssid = pkt.info.decode(errors="replace")

        rssi = None
        if pkt.haslayer(RadioTap):
            rssi = getattr(pkt.getlayer(RadioTap), "dBm_AntSignal", None)

        print(f"{mac} -> {ssid or '(broadcast)'} | RSSI: {rssi} dBm")

sniff(iface="wlp0s20u3", prn=handle_packet, store=False)

mac = "X2:78:B2:XX:YY:ZZ"
oui = mac.replace(':', '')[:6]
print(get_oui(oui))