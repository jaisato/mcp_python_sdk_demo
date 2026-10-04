from __future__ import annotations

import json

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool

from app.common.github_api import repo_latest_commits as _repo_latest_commits
from app.common.github_api import repo_summary as _repo_summary
from app.common.github_api import search_repositories as _search_repositories

server = Server('github-api-python-sdk')

@server.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(name='repo_summary', description='Return public GitHub repository metadata.', inputSchema={'type':'object','properties':{'owner':{'type':'string'},'repo':{'type':'string'}},'required':['owner','repo']}),
        Tool(name='repo_latest_commits', description='Return latest commits for a public GitHub repository.', inputSchema={'type':'object','properties':{'owner':{'type':'string'},'repo':{'type':'string'},'limit':{'type':'integer','default':5}},'required':['owner','repo']}),
        Tool(name='search_repositories', description='Search public GitHub repositories ordered by stars.', inputSchema={'type':'object','properties':{'query':{'type':'string'},'limit':{'type':'integer','default':5}},'required':['query']}),
    ]

@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    if name == 'repo_summary': data = await _repo_summary(arguments['owner'], arguments['repo'])
    elif name == 'repo_latest_commits': data = await _repo_latest_commits(arguments['owner'], arguments['repo'], int(arguments.get('limit',5)))
    elif name == 'search_repositories': data = await _search_repositories(arguments['query'], int(arguments.get('limit',5)))
    else: raise ValueError(f'Unknown tool: {name}')
    return [TextContent(type='text', text=json.dumps(data, ensure_ascii=False))]

async def main():
    async with stdio_server() as streams:
        await server.run(streams[0], streams[1], server.create_initialization_options())

if __name__ == '__main__':
    import asyncio
    asyncio.run(main())
