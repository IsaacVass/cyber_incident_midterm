# ************************** imports
import socket # connections
import sys
import configparser # parsingn the inputs in the .conf file
import ipaddress # checking for a valid ip address
import subprocess # warnings to desktop user
import logging # creating logs for the service
import logging.config # setting up logging parameters

# ************************** Helper Functions
def safe_cast(val, to_type, default=None):
    try:
        return to_type(val)
    except (ValueError, TypeError):
        return default

def is_valid_ip(ip):
    try:
        # Validate the IP address using ipaddress.ip_address
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        # Handle invalid IP addresses
        return False

def is_valid_port(port):
    if 0 <= port <= 65535:
        return True
    else:
        return False
# ************************************ Main Logic
# **** initializing values

# Initialize parser
config = configparser.ConfigParser()

# Read the .conf file
config.read('listener.conf')

# Access values from conf file
host_input = config.get('network', 'host')
port_input = config.get('network', 'port')
backlog_input = config.get('network', 'backlog')

log_directory = config.get('logging', 'log_directory')
log_traffic = config.get('logging', 'log_traffic')

block_ip = config.get('security', 'block_ip')
warn_user = config.get('security', 'warn_user')

# convert inputs
HOST = safe_cast(host_input, str)
PORT = safe_cast(port_input, int)

BACKLOG = safe_cast(backlog_input, int)

LOG_DIRECTORY = safe_cast(log_directory, str) or 'logs'
LOG_TRAFFIC = safe_cast(log_traffic, bool) or True

BLOCK_IP = safe_cast(block_ip, bool) or True
WARN_USER = safe_cast(warn_user, bool) or True

# set up logging
logging.basicConfig(
    filename=f"{LOG_DIRECTORY}/server.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)
 
# validate results
if (HOST is None) or (PORT is None) or (BACKLOG is None) or (not is_valid_ip(HOST)):
    # print error message for matching error
    print("invalid inputs")
    if (HOST is None) or (not is_valid_ip_(HOST)):
        print("Host ip is invalid")
    if (PORT is None):
        print("Port is invalid")
    elif (not is_valid_port(PORT)):
        print("Port is invalid")
    if (BACKLOG is None):
        print("Backlog is invalid")
    print("fix inputs in the sensor.conf file")

else:
    # **** Server
    # is valid inputs host the server

    # Create a socket object
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        # Bind the socket to the address and port
        server_socket.bind((HOST, PORT))
    except socket.error as msg:
        print(f"Bind failed. Error Code: {msg[0]} Message: {msg[1]}")
        sys.exit()

    print(f"Server listening on {HOST}:{PORT}")
    logging.info(f"Server Started on {HOST}:{PORT}")

    # Start listening for incoming connections
    server_socket.listen(BACKLOG)

    while True:
        # **** Connection
        client_socket, address = server_socket.accept()
        print(f"Connected by {address}")
        if (WARN_USER):
            subprocess.run(["notify-send", "Warning", f"Honeypot Connection: {address} \n Starting Defensive Measures"])
        if(LOG_TRAFFIC):
            logging.warning(f"connection from {address}")


        try:
            # Receive data from client
            data = client_socket.recv(1024)
            if data:
                print(f"Received: {data.decode()}")
                # Echo the message back
                client_socket.sendall(data)
        except Exception as e:
            print(f"Error reading from client: {e}")
        finally:
            client_socket.close()
            logging.info(f"Server Stopped {HOST}{PORT}")

