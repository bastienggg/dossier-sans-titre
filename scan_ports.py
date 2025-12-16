import socket
import concurrent.futures
from datetime import datetime

def generate_ip_range(start_ip, end_ip):
    """Génère toutes les IPs entre start_ip et end_ip"""
    def ip_to_int(ip):
        parts = list(map(int, ip.split('.')))
        return (parts[0] << 24) + (parts[1] << 16) + (parts[2] << 8) + parts[3]
    
    def int_to_ip(num):
        return f"{(num >> 24) & 255}.{(num >> 16) & 255}.{(num >> 8) & 255}.{num & 255}"
    
    start = ip_to_int(start_ip)
    end = ip_to_int(end_ip)
    
    for ip_num in range(start, end + 1):
        yield int_to_ip(ip_num)

def scan_port(ip, port, timeout=2):
    """Scanne un port sur une IP donnée"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((ip, port))
        sock.close()
        
        if result == 0:
            return (ip, port, True)
        return (ip, port, False)
    except socket.error:
        return (ip, port, False)

def main():
    # Plages à scanner: 225-229 et 234-239
    ip_ranges = [
        ("164.81.225.0", "164.81.229.255"),
        ("164.81.234.0", "164.81.239.255"),
    ]
    port = 5173
    timeout = 2  # secondes
    max_workers = 100  # nombre de threads simultanés
    
    print("=" * 60)
    print(f"Scanner de ports - Recherche d'applications sur le port {port}")
    print("=" * 60)
    print("Plages à scanner:")
    for start, end in ip_ranges:
        print(f"  • {start} -> {end}")
    print(f"Port: {port}")
    print(f"Timeout: {timeout}s")
    print(f"Threads: {max_workers}")
    print("=" * 60)
    
    # Générer toutes les IPs de toutes les plages
    ips = []
    for start_ip, end_ip in ip_ranges:
        ips.extend(list(generate_ip_range(start_ip, end_ip)))
    total_ips = len(ips)
    print(f"Nombre total d'adresses à scanner: {total_ips}")
    print("=" * 60)
    
    start_time = datetime.now()
    open_ports = []
    scanned = 0
    
    print("\nScan en cours...\n")
    
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(scan_port, ip, port, timeout): ip for ip in ips}
        
        for future in concurrent.futures.as_completed(futures):
            ip, p, is_open = future.result()
            scanned += 1
            
            if scanned % 100 == 0 or scanned == total_ips:
                progress = (scanned / total_ips) * 100
                print(f"Progression: {scanned}/{total_ips} ({progress:.1f}%)", end='\r')
            
            if is_open:
                open_ports.append(ip)
                print(f"\n✓ TROUVÉ: {ip}:{port} - Port OUVERT!")
    
    end_time = datetime.now()
    duration = end_time - start_time
    
    print("\n")
    print("=" * 60)
    print("RÉSULTATS DU SCAN")
    print("=" * 60)
    print(f"Durée du scan: {duration}")
    print(f"Adresses scannées: {total_ips}")
    print(f"Ports ouverts trouvés: {len(open_ports)}")
    
    if open_ports:
        print("\nAdresses avec le port 3000 ouvert:")
        print("-" * 40)
        for ip in sorted(open_ports):
            print(f"  • http://{ip}:{port}")
    else:
        print("\nAucun port ouvert trouvé dans cette plage.")
    
    print("=" * 60)

if __name__ == "__main__":
    main()
