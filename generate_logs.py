# generate_logs.py — Генерація синтетичного журналу МЕ для тестування
import pandas as pd
import numpy as np
import random
from datetime import datetime, timedelta

random.seed(42)
np.random.seed(42)

BASE_TIME = datetime(2026, 1, 15, 8, 0, 0)

NORMAL_IPS = [f'10.0.0.{i}' for i in range(1, 30)]
TARGET_IP = '10.0.0.1'
ATTACKERS = {
    '192.168.1.55': 'SYN',
    '10.0.5.101': 'NULL',
    '172.16.3.22': 'UDP',
    '192.168.10.7': 'XMAS',
    '10.0.1.99': 'ICMP',
}

rows = []

# Легітимний трафік
for _ in range(44000):
    t = BASE_TIME + timedelta(seconds=random.randint(0, 86400))
    ip = random.choice(NORMAL_IPS)
    port = random.choice([80, 443, 22, 3389, 8080, 53])
    rows.append({'timestamp': t, 'ip_src': ip, 'ip_dst': TARGET_IP,
                 'port_src': random.randint(1024, 65535), 'port_dst': port,
                 'protocol': 'TCP', 'action': 'ALLOW', 'flags': 'SYN ACK',
                 'bytes': random.randint(64, 1500), 'ttl': 64})

# Атаки сканування
for ip, scan_type in ATTACKERS.items():
    attack_start = BASE_TIME + timedelta(hours=random.randint(0, 20))
    num_ports = random.randint(800, 1500)
    ports = random.sample(range(1, 10001), num_ports)

    for i, port in enumerate(ports):
        t = attack_start + timedelta(milliseconds=i * 80)
        proto = 'ICMP' if scan_type == 'ICMP' else ('UDP' if scan_type == 'UDP' else 'TCP')
        if scan_type == 'SYN': flags = 'SYN'
        elif scan_type == 'NULL': flags = ''
        elif scan_type == 'XMAS': flags = 'FIN PSH URG'
        else: flags = ''
        rows.append({'timestamp': t, 'ip_src': ip, 'ip_dst': TARGET_IP,
                     'port_src': random.randint(1024, 65535), 'port_dst': port,
                     'protocol': proto, 'action': 'DENY', 'flags': flags,
                     'bytes': 40, 'ttl': 64})

df = pd.DataFrame(rows).sort_values('timestamp')
df.to_csv('C:\\Users\\ПК\\Desktop\\Курсова 2.0\\firewall_logs.csv', index=False)
print(f'Згенеровано {len(df)} записів -> firewall_logs.csv')
