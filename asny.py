import asyncio

async def handle_client(reader, writer):
    try:
        request = await reader.read(4096)
        print("Received:", request.decode(errors="replace"))

        body = "Server is working!"

        response = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n"
            "\r\n"
            f"{body}"
        )

        writer.write(response.encode())
        await writer.drain()

    except Exception as e:
        print("Error:", e)

    finally:
        writer.close()
        await writer.wait_closed()


async def main():
    server = await asyncio.start_server(
        handle_client,
        "0.0.0.0",
        8080
    )

    async with server:
        await server.serve_forever()


asyncio.run(main())
