# ************************** imports
import socket # connections
import sys 
import configparser # parsingn the inputs in the .conf file
import ipaddress # checking for a valid ip address
import subprocess # warnings to desktop user
import logging # creating logs for the service
import logging.config # setting up logging parameters
import asyncio # running multiple ports at once

# ************************** Helper Functions
# cast to the right value or returns null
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

def run_command(command):
  try:
    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    )
    return True, result.stdout
  except subprocess.CalledProcessError as e:
    return False, e.stderr


def block_ip_iptables(ip_address):
  # -A INPUT: Append to input chain
  # -s <ip>: Source IP address
  # -j DROP: Drop the packet entirely
  cmd = ["iptables", "-I", "INPUT", "-s", ip_address, "-j", "DROP"]
  success, output = run_command(cmd)
  if success:
    print(f"[+] Successfully blocked IP: {ip_address}")
    logging.warning(f"blocked {ip_address}")
  else:
    print(f"[-] Failed to block IP {ip_address}: {output.strip()}")
    logging.warning(f"failed t9o ban {ip_address}")

# ************************************ Input Parsing Logic From conf file
# **** initializing values

# Initialize parser
config = configparser.ConfigParser()

# Read the .conf file
config.read('listener.conf')

# Access values from conf file
host_input = config.get('network', 'host')
ports_input = config.get('network', 'ports')
backlog_input = config.get('network', 'backlog')

log_directory = config.get('logging', 'log_directory')
log_traffic = config.getboolean('logging', 'log_traffic', fallback = True)

block_ip = config.getboolean('security', 'block_ip', fallback = False)
warn_user = config.getboolean('security', 'warn_user', fallback = True)

# convert inputs to proper types
HOST = safe_cast(host_input, str)
PORTS = [safe_cast(item.strip(), int) for item in ports_input.split(',')]

valid_ports = True
if PORTS is None:
    valid_ports = False
else:
    for port in PORTS:
        if (port is None) or (not is_valid_port(port)):
            valid_ports = False



BACKLOG = safe_cast(backlog_input, int)

LOG_DIRECTORY = safe_cast(log_directory, str) or 'logs'
LOG_TRAFFIC = safe_cast(log_traffic, bool) or True

BLOCK_IP = block_ip
WARN_USER = warn_user

# set up logging
logging.basicConfig(
    filename=f"{LOG_DIRECTORY}/server.log",
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s"
)

VALID_INPUTS = False
 
# validate results
if (HOST is None) or (not valid_ports) or (BACKLOG is None) or (not is_valid_ip(HOST)):
    # print error message for matching error
    print("invalid inputs")
    if (HOST is None) or (not is_valid_ip_(HOST)):
        print("Host ip is invalid")
    if (not valid_ports):
        print("invalid ports")
    if (BACKLOG is None):
        print("Backlog is invalid")
    print("fix inputs in the sensor.conf file")

else:
    # all inputs are valid and script can run
    VALID_INPUTS = True
    
    

# ************ Async methods and main function for honeypot

async def handle_client(reader, writer): # handles the connections
    try:
        # Get the attacker's address tuple: (ip_address, port)
        client_ip, client_port = writer.get_extra_info("peername")
        # get local address information
        local_addr = writer.get_extra_info('sockname')
        local_port = local_addr[1]
        # default response
        head = "HTTP/1.1 200 OK"
        body = "Server is working!"
        content_type = "text/html"
        # Behavior based on the port
        # changes response to mimic a service
        if local_port == 80:
            body = "<html><body><h1>Apache2 Ubuntu Default Page</h1></body></html>"
            content_type = "text/html; charset=UTF-8"

        elif local_port == 443:
            body = "<html><body><h1>Welcome to nginx!</h1></body></html>"
            content_type = "text/html; charset=UTF-8"

        elif local_port == 445:
            body = "Microsoft Windows Network"
            content_type = "text/plain"

        elif local_port == 3306:
            body = "MySQL Server 8.0"
            content_type = "text/plain"

        elif local_port == 3386:
            body = "Microsoft Terminal Services"
            content_type = "text/plain"

        elif local_port == 8080:
            body = "<html><body><h1>Apache Tomcat</h1></body></html>"
            content_type = "text/html; charset=UTF-8"

        elif local_port == 3000:
            body = "<html><body><h1>Welcome</h1></body></html>"
            content_type = "text/html; charset=utf-8"

        elif local_port == 8000 or local_port == 8081 or local_port == 8082:
            body = "<html><body><h1>Python HTTP Server</h1></body></html>"
            content_type = "text/html; charset=utf-8"


        # crafting response
        response = (
            f"{head}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Content-Type: {content_type}\r\n"
            "Connection: close\r\n"
            "\r\n"
            f"{body}"
        )
        
        logging.warning(f"{client_ip}:{client_port} connection on {HOST}:{local_port}")


        if local_port == 22:
            # SSH protocol identification banner
            # fakes ssh to get their information then cloases not real ssh
            banner = b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.8\r\n"

            writer.write(banner)
            await writer.drain()

            logging.warning(f"Fake SSH banner sent to {peer}")

            # Read client's SSH identification string
            data = await asyncio.wait_for(
                reader.readline(),
                timeout=10
            )

            logging.warning(f"Fake SSH Client identification: {data!r}")

        else:
            writer.write(response.encode())
            await writer.drain()

            # logging the interaction and request
            request = await reader.read(4096)

            request_text = request.decode("utf-8", errors="replace")
            logging.warning(f"{HOST}:{local_port} requested %r", request_text)

        if (WARN_USER):
            subprocess.run(["notify-send", "Warning", f"Connection on {HOST}:{local_port} \n Starting Defensive Measures"])
        
        if (BLOCK_IP):
            block_ip_iptables(client_ip)


        print(f"Request arrived on port {local_port}")
    except Exception as e:
        logging.warning("error in a user connection")
    finally:
        writer.close()
        await writer.wait_closed() 

async def start_server_on_port(port):
    server = await asyncio.start_server(handle_client, HOST, port)
    logging.info(f"Server Started on {HOST}:{port}")
    if (WARN_USER):
        subprocess.run(["notify-send", "Warning", f"Honeypot servers started on {HOST}:{port} "])
    async with server:
        await server.serve_forever()

async def main():
    try:
        if VALID_INPUTS:
            await asyncio.gather(*(start_server_on_port(port) for port in PORTS))
    except OSError as e:
        print(f"Startup failed (Port might already be in use): {e}")
    except Exception as e:
        print(f"An unexpected global error occurred: {e}")
    finally:
        print(f"servers on {HOST} stopped")
        logging.info(f"servers on {HOST} stopped")
        subprocess.run(["notify-send", "Warning", f"Honeypot servers stopped on {HOST}"])

if __name__ == '__main__':
    asyncio.run(main())

