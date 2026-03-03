#!/usr/bin/env python3

from scapy.all import IP, UDP, Raw, send
import threading
import time
import argparse
import math

def send_packets(thread_id, flows, dest_ip, dest_port,
                 pps_per_thread, duration, base_src_port):
    """
    Ogni thread invia pacchetti per un sottoinsieme di flussi,
    cercando di mantenere ~pps_per_thread pacchetti/secondo.
    """
    start_time = time.time()
    end_time = start_time + duration

    # Flussi assegnati a questo thread: liste di porte sorgente
    src_ports = [base_src_port + f for f in flows]

    # Pre-costruisco i pacchetti (solo la parte L3/L4)
    pkts = [
        IP(dst=dest_ip) / UDP(sport=sp, dport=dest_port) / Raw(f"flow {sp} thread {thread_id}")
        for sp in src_ports
    ]

    if not pkts:
        return

    while True:
        now = time.time()
        if now >= end_time:
            break

        sent = 0
        loop_start = now

        # Invia fino a pps_per_thread pacchetti in questo "secondo logico"
        while sent < pps_per_thread and time.time() < end_time:
            for pkt in pkts:
                send(pkt, verbose=False)
                sent += 1
                if sent >= pps_per_thread or time.time() >= end_time:
                    break

        # Se ho finito prima di 1s, dormo il resto
        elapsed = time.time() - loop_start
        if elapsed < 1.0:
            time.sleep(1.0 - elapsed)


def main():
    parser = argparse.ArgumentParser(description="Sender UDP con N flussi e rate in PPS.")
    parser.add_argument("--dest-ip", default="192.168.2.4",
                        help="IP di destinazione (default: 192.168.2.4)")
    parser.add_argument("--dest-port", type=int, default=8887,
                        help="Porta di destinazione (default: 8887)")
    parser.add_argument("--flows", type=int, default=10,
                        help="Numero di flussi (porte sorgente distinte)")
    parser.add_argument("--pps", type=int, default=200,
                        help="Pacchetti totali al secondo (default: 200)")
    parser.add_argument("--duration", type=int, default=30,
                        help="Durata dell'esperimento in secondi (default: 30)")
    parser.add_argument("--threads", type=int, default=6,
                        help="Numero di thread (default: 6)")
    parser.add_argument("--base-src-port", type=int, default=40000,
                        help="Porta sorgente di base (default: 40000)")

    args = parser.parse_args()

    flows = max(1, args.flows)
    threads = max(1, min(args.threads, flows))  # non più thread che flussi
    pps = max(1, args.pps)

    print(f"[Sender] Dest={args.dest_ip}:{args.dest_port} | "
          f"flows={flows} | pps={pps} | duration={args.duration}s | threads={threads}")

    # Assegna i flussi ai thread (bilanciamento semplice)
    flows_per_thread = math.ceil(flows / threads)
    all_flow_ids = list(range(flows))

    threads_list = []
    for t_id in range(threads):
        start = t_id * flows_per_thread
        end = min((t_id + 1) * flows_per_thread, flows)
        sub_flows = all_flow_ids[start:end]
        if not sub_flows:
            continue

        pps_per_thread = pps // threads
        if pps_per_thread < 1:
            pps_per_thread = 1

        th = threading.Thread(
            target=send_packets,
            args=(t_id, sub_flows, args.dest_ip, args.dest_port,
                  pps_per_thread, args.duration, args.base_src_port),
            daemon=True
        )
        threads_list.append(th)

    # Avvia i thread
    for th in threads_list:
        th.start()

    # Attendi la fine dell'esperimento
    time.sleep(args.duration)
    print("[Sender] Esperimento terminato.")

if __name__ == "__main__":
    main()