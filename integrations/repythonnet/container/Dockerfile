# RePythonNET-MCP is a project of SEKOIA.IO, MIT licence: https://github.com/SEKOIA-IO/RePythonNET-MCP
# This file is only cti-team's recipe to run it in a hardened container; none of its code is in this repository.
# RePythonNET MCP server (.NET static analysis). Built from the upstream copy in infra/mcp/RePythonNET-MCP,
# passed as the named context "upstream" (only server.py, start.sh and dll/ are copied: never data/).
FROM python:3.11.18-slim-trixie@sha256:07d4824036af339fa1b6ef769cc99d9c10a141769538b52b3b597c84f7a7b535

# mono-complete is required by pythonnet (CLR host) and dnlib.
RUN apt-get update \
    && apt-get install -y --no-install-recommends mono-complete curl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 pythonnet \
    && useradd --uid 10001 --gid 10001 --home-dir /home/pythonnet --create-home --shell /usr/sbin/nologin pythonnet

WORKDIR /app
COPY requirements.lock.txt /app/requirements.lock.txt
RUN pip install --no-cache-dir -r requirements.lock.txt

COPY --from=upstream dll/ /app/dll/
COPY --from=upstream server.py start.sh /app/
# /data/samples stays EMPTY and is never mounted (lab Rule 0): binaries arrive through POST /upload.
RUN chmod 0555 /app/start.sh \
    && mkdir -p /data/pythonnet_projects /data/samples /app/logs \
    && chown -R pythonnet:pythonnet /data /app/logs

USER pythonnet
ENV PYTHONUNBUFFERED=1 WEB_SERVER_PORT=8001 HOME=/home/pythonnet
EXPOSE 8001
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD curl -fsS -o /dev/null -X POST http://127.0.0.1:8001/mcp \
        -H 'Content-Type: application/json' -H 'Accept: application/json' \
        -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' || exit 1
CMD ["/app/start.sh"]
