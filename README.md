# **Honeypot and testing for Midterm guide**

## what is it
multi_listen.py is the main code for the honeypot system
listener.conf controls its behavior
attacker.sh is the test attacking script

## setting up
1. put the files in the same directory or at least the .conf and .py files

2. make the files executable
    chmod -x multi_listen.py
    chmod -x attacker.sh

3. enter desired settings in listener.conf

## running the files
1. start the honeypot
    python multi_listen.py

2. run the attacking script
    sudo attacker.sh

3. see the created files from both scripts
    {target_ip_address_output.txt} for the attacker script nmap
    logging file specified in listener.conf for the honeypot

4. try it with different configurations, although you will need to unblock it between tests if it had blocking ips turned on

### feature list at least how I counted it
1. Multiple ports - honeypot can simulatiously run and handle multiple ports
2. Warning users - user is warned with subprocess appears on desktop
3. Logging - honeypot users logger to keep logs
4. Conf file - logic seperate from controls
5. Safe Coding - validates inputs from the conf file
6. Does not crash - can handle inputs ( slow http can take it down, but with blocking it can do more)
7. Identifying Connecitons - Ports know when attackers connect to them
8. Port Services - ports each mimic a service to nmap and basic curl requests
9. Capturing user inputs - logs write what the attackers send
10. Mimicing ssh - port 22 has a ssh response and handshake (not fully implemented though just enough to get the ip and port)
11. Capturing ips - honeypot catches the ip and port of attackers
12. Blocking ips - code has the option to block ips of attackers
13. Comments - code is well commented
14. Documentation - README.md
15. testing script - attacker.sh

# thank you for your time
