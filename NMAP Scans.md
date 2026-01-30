
# SINGLE TARGET
export IP=

#FULL_TCP
sudo nmap -sS -T4 -p- -Pn -n --open \
  --min-rate 1000 --max-retries 3 \
  --disable-arp-ping \
  -oG full_tcp_$IP.gnmap \
  -oN full_tcp_$IP.nmap \
  $IP

#SHOW_OPEN_TCP_PORTS
TCP_PORTS=$(grep "/tcp.*open" full_tcp_$IP.gnmap \
  | awk -F'Ports: ' '{print $2}' \
  | tr ',' '\n' \
  | awk -F'/' '{print $1}' \
  | paste -sd,)

#TCP_ENUM
if [ -n "$TCP_PORTS" ]; then
  sudo nmap -sC -sV -T4 -Pn -n \
    --disable-arp-ping \
    -p $TCP_PORTS \
    -oG enum_tcp_$IP.gnmap \
    -oN enum_tcp_$IP.nmap \
    $IP
fi


#FULL_UDP
sudo nmap -sU -T4 -Pn -n --open \
  --top-ports 200 \
  --max-retries 3 \
  -oG udp_$IP.gnmap \
  -oN udp_$IP.nmap \
  $IP
  
#SHOW_OPEN_UDP_PORTS
UDP_PORTS=$(grep "/udp.*open" full_udp_$IP.gnmap \
  | awk -F'Ports: ' '{print $2}' \
  | tr ',' '\n' \
  | awk -F'/' '{print $1}' \
  | paste -sd,)

#UDP_ENUM
if [ -n "$UDP_PORTS" ]; then
  sudo nmap -sU -sC -sV -T4 -Pn -n \
    --disable-arp-ping \
    -p $UDP_PORTS \
    -oG enum_udp_$IP.gnmap \
    -oN enum_udp_$IP.nmap \
    $IP
fi



# MULTIPLE TARGETS
Nano ips.txt

for IP in $(cat ips.txt); do

  sudo nmap -sS -T4 -p- -Pn -n --open \
    --min-rate 1000 --max-retries 3 \
    -oG full_tcp_$IP.gnmap \
    -oN full_tcp_$IP.nmap \
    $IP

  TCP_PORTS=$(grep "/tcp.*open" full_tcp_$IP.gnmap \
    | awk -F'Ports: ' '{print $2}' \
    | tr ',' '\n' \
    | awk -F'/' '{print $1}' \
    | paste -sd,)

  if [ -n "$TCP_PORTS" ]; then
    sudo nmap -sC -sV -T4 -Pn -n \
      -p $TCP_PORTS \
      -oG enum_tcp_$IP.gnmap \
      -oN enum_tcp_$IP.nmap \
      $IP
  fi

done

  
#TCP_OPEN
  TCP_PORTS=$(grep "/tcp.*open" full_tcp_$IP.gnmap | awk -F'Ports: ' '{print $2}' | tr ',' '\n' | awk -F'/' '{print $1}' | tr '\n' ',' | sed 's/,$//')
  
  #TCP_ENUM
  sudo nmap -A -sV -sC -T4 -p $TCP_PORTS -Pn -n -vvv --disable-arp-ping -oG full_enum_tcp_$IP.gnmap -oN live_hosts.nmap $IP
done

for IP in $(cat ips.txt); do
#UDP
  sudo nmap -sU -T4 -p- -Pn -n --open -vvv --min-rate 800 --max-retries 3 --disable-arp-ping -oG full_udp_$IP.gnmap -oN live_hosts.nmap $IP
  
#UDP_OPEN
  UDP_PORTS=$(grep "/udp.*open" full_udp_$IP.gnmap | awk -F'Ports: ' '{print $2}' | tr ',' '\n' | awk -F'/' '{print $1}' | tr '\n' ',' | sed 's/,$//')
  
#UDP_ENUM
  sudo nmap -A -sV -sC -sU -T4 -p $UDP_PORTS -Pn -n -vvv --disable-arp-ping -oG full_enum_udp_$IP.gnmap -oN live_hosts.nmap $IP
done