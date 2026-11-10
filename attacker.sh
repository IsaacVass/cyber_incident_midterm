#!/bin/bash

# *** Attacking script for midterm ***
#     *  tests the features of the script
echo "-----starting attack script to test the cyber midterm-----"

# simuate attack - find ports - connect to them
ip="127.0.0.1"
ip_file=$(echo "$ip" | tr '.' '_')
filename="output_$ip_file.txt"
echo "$filename"

# scan local ports
echo ""
echo "-----scanning ports with nmap----"
nmap -sS -oG "$filename" "$ip" | grep open
echo ""

# parse ports
open_ports=$(grep open "$filename")

# Keeps only digits and spaces
open_ports=$(echo "$open_ports" | tr -cd ' 0-9')
ip_add=$(echo "$ip" | tr -cd ' 0-9')
# the ip address was also captured so remove that
open_ports=$(echo "$open_ports" | sed -E "s/\b$ip_add\b//g"| xargs)

echo "----open ports-----"
echo "$open_ports"
echo ""

echo "----attacking open ports----"
# Read comma- or space-separated ports into an array
IFS=', ' read -r -a port_array <<< "$open_ports"

# Loop through them safely
for port in "${port_array[@]}"; do
	# Skip empty entries if formatting had double spaces/commas (not only the port)
    [[ -z "$port" ]] && continue
    echo "Attacking port: $port"
    if [[ "$port" == "22" ]]; then
	    # ssh connection
	    ssh -vvv testuser@127.0.0.1 -p 22
    else
	    # curl the port
	    curl -v 127.0.0.1:"$port"
    fi
done


