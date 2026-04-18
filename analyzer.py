import struct
import sys

# convert ip address from bytes to string
def bytes_to_ip(data):
    return ".".join(map(str, data))

def analyze_pcap(file_path):
    try:
        f = open(file_path, 'rb')
    except FileNotFoundError:
        print("File not found.")
        return

    # 24 bytes
    global_header = f.read(24)
    if len(global_header) < 24:
        return

    # first 4 bytes
    magic_number = struct.unpack('I', global_header[0:4])[0]
    

    if magic_number == 0xa1b2c3d4:
        endian = '>'
    elif magic_number == 0xd4c3b2a1:
        endian = '<'
    else:
        return

    connections = {}
    first_packet_timestamp = None
    
    while True:
        # packet header is 16 bytes
        packet_header = f.read(16)
        if len(packet_header) < 16:
            break
            
        header_data = struct.unpack(endian + 'IIII', packet_header)
        ts_sec = header_data[0]
        ts_usec = header_data[1]
        incl_len = header_data[2]
        
        # relative time
        packet_time = ts_sec + (ts_usec / 1000000.0)
        if first_packet_timestamp is None:
            first_packet_timestamp = packet_time
        relative_time = packet_time - first_packet_timestamp
        
        # read packet data
        packet_data = f.read(incl_len)
        
        # ethernet header byte 14
        eth_header = packet_data[:14]
        
        # ip Header byte 14
        ip_header = packet_data[14:34]
        if len(ip_header) < 20: 
            continue
        
        protocol = ip_header[9]
        if protocol != 6:
            continue
            
        ip_len_total = struct.unpack('>H', ip_header[2:4])[0]
        ip_header_len = (ip_header[0] & 0x0F) * 4
        src_ip = bytes_to_ip(ip_header[12:16])
        dst_ip = bytes_to_ip(ip_header[16:20])
        
        # tcp header
        tcp_start = 14 + ip_header_len
        tcp_header = packet_data[tcp_start : tcp_start + 20]
        if len(tcp_header) < 20: continue
        
        src_port = struct.unpack('>H', tcp_header[0:2])[0]
        dst_port = struct.unpack('>H', tcp_header[2:4])[0]
        seq_num = struct.unpack('>I', tcp_header[4:8])[0]
        ack_num = struct.unpack('>I', tcp_header[8:12])[0]
        
        # header length and flags
        data_offset = (tcp_header[12] >> 4) * 4
        flags = tcp_header[13]
        
        is_syn = (flags & 0x02) != 0
        is_ack = (flags & 0x10) != 0
        is_fin = (flags & 0x01) != 0
        is_rst = (flags & 0x04) != 0
        
        window_size = struct.unpack('>H', tcp_header[14:16])[0]
        
        # tcp payload size
        payload_size = ip_len_total - ip_header_len - data_offset
        
        # identify connection
        if (src_ip, src_port) < (dst_ip, dst_port):
            conn_id = (src_ip, src_port, dst_ip, dst_port)
            direction = 'forward'
        else:
            conn_id = (dst_ip, dst_port, src_ip, src_port)
            direction = 'backward'
            
        if conn_id not in connections:
            connections[conn_id] = {
                'syn_count': 0, 'fin_count': 0, 'rst_count': 0,
                'first_syn_time': None, 'last_fin_time': None,
                'packets_fwd': 0, 'packets_back': 0,
                'bytes_fwd': 0, 'bytes_back': 0,
                'is_established_before': not is_syn,
                'packets': [],
                'window_sizes': []
            }
            
        c = connections[conn_id]
        
        if is_syn:
            c['syn_count'] += 1
            if c['first_syn_time'] is None:
                c['first_syn_time'] = relative_time
        if is_fin:
            c['fin_count'] += 1
            c['last_fin_time'] = relative_time
        if is_rst:
            c['rst_count'] += 1
            
        if direction == 'forward':
            c['packets_fwd'] += 1
            c['bytes_fwd'] += payload_size
        else:
            c['packets_back'] += 1
            c['bytes_back'] += payload_size
            
        c['window_sizes'].append(window_size)
        c['packets'].append({'time': relative_time, 'seq': seq_num, 'ack': ack_num, 'size': payload_size, 'dir': direction})

    f.close()


    complete_conns = []
    total_resets = 0
    open_connections = 0
    established_before = 0
    
    for cid, c in connections.items():
        state = "S" + str(c['syn_count']) + "F" + str(c['fin_count'])
        if c['rst_count'] > 0:
            state = "R"
            total_resets += 1

        if c['is_established_before']:
            established_before += 1
            
        if c['fin_count'] > 0:
            last_pkt_time = c['packets'][-1]['time']
            if last_pkt_time > c['last_fin_time']:
                open_connections += 1
        else:
            open_connections += 1

        # check if Complete 
        if c['syn_count'] >= 1 and c['fin_count'] >= 1:
            complete_conns.append(c)

    durations = []
    all_rtts = []
    packet_counts = []
    window_sizes = []

    for c in complete_conns:
        durations.append(c['last_fin_time'] - c['first_syn_time'])
        packet_counts.append(c['packets_fwd'] + c['packets_back'])
        window_sizes.extend(c['window_sizes'])
        
        # rtt calculation
        # scan packets for matching ACK
        for i in range(len(c['packets'])):
            p = c['packets'][i]
            effective_size = p['size'] if p['size'] > 0 else 1
            expected_ack = p['seq'] + effective_size
            
            # only first matching ACK in the opposite direction
            for j in range(i + 1, len(c['packets'])):
                match = c['packets'][j]
                if match['dir'] != p['dir'] and match['ack'] == expected_ack:
                    all_rtts.append(match['time'] - p['time'])
                    break

    print("Total connections: " + str(len(connections)))
    print("Complete connections: " + str(len(complete_conns)))
    print("Reset connections: " + str(total_resets))
    print("Connections established before: " + str(established_before))
    print("Connections still open: " + str(open_connections))
    
    if complete_conns:
        print("\n--- Statistics for Complete Connections ---")
        
        avg_dur = sum(durations) / len(durations)
        print("Duration: min={0:.3f}, mean={1:.3f}, max={2:.3f}".format(min(durations), avg_dur, max(durations)))
        
        if all_rtts:
            avg_rtt = sum(all_rtts) / len(all_rtts)
            print("RTT: min={0:.3f}, mean={1:.3f}, max={2:.3f}".format(min(all_rtts), avg_rtt, max(all_rtts)))
            
        avg_pkts = sum(packet_counts) / len(packet_counts)
        print("Packets: min={0}, mean={1:.1f}, max={2}".format(min(packet_counts), avg_pkts, max(packet_counts)))
        
        avg_win = sum(window_sizes) / len(window_sizes)
        print("Win Size: min={0}, mean={1:.1f}, max={2}".format(min(window_sizes), avg_win, max(window_sizes)))


if __name__ == "__main__":
    if len(sys.argv) > 1:
        analyze_pcap(sys.argv[1])
    else:
        print("Usage: python script.py <filename.pcap>")