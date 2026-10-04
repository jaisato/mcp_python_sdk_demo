from __future__ import annotations

import json

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import TextContent, Tool

from app.common.document_converter import convert_document

server = Server('document-converter-python-sdk')

@server.list_tools()
async def list_tools() -> list[Tool]:
    return [Tool(name='convert_document_tool', description='Convert Markdown/HTML/text to markdown, HTML, DOCX or PDF.', inputSchema={'type':'object','properties':{'text':{'type':'string'},'source_format':{'type':'string','default':'markdown'},'output_format':{'type':'string','enum':['markdown','html','docx','pdf'],'default':'pdf'}},'required':['text']})]

@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    if name != 'convert_document_tool': raise ValueError(f'Unknown tool: {name}')
    data=convert_document(arguments.get('text',''), arguments.get('source_format','markdown'), arguments.get('output_format','pdf'), '/data/out')
    return [TextContent(type='text', text=json.dumps(data, ensure_ascii=False))]

async def main():
    async with stdio_server() as streams:
        await server.run(streams[0], streams[1], server.create_initialization_options())

if __name__ == '__main__':
    import asyncio
    asyncio.run(main())
