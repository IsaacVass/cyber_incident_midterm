import asyncio

async def handle_client(reader, writer):
    # Get the local address tuple: (ip_address, port)
    local_addr = writer.get_extra_info('sockname')
    local_port = local_addr[1]
    
    # Behavior based on the port
    if local_port == 8080:
        response = b"Hello from the MAIN port (8080)! You get full features.\n"
    elif local_port == 8081:
        response = b"Hello from the ADMIN port (8081)! Welcome administrator.\n"
    else:
        response = b"Hello from a secondary port! Limited features available.\n"
        
    print(f"Request arrived on port {local_port}")
    
    writer.write(response)
    await writer.drain()
    writer.close()

async def start_server_on_port(port):
    server = await asyncio.start_server(handle_client, '127.0.0.1', port)
    print(f"Listening on port {port}...")
    async with server:
        await server.serve_forever()

async def main():
    ports = [8080, 8081, 8082]
    await asyncio.gather(*(start_server_on_port(port) for port in ports))

if __name__ == '__main__':
    asyncio.run(main())