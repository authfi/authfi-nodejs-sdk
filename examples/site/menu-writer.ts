import { createOpenAI } from '@ai-sdk/openai';
import { createMastra } from '@authfi/sdk/mastra';
import { connect } from '@authfi/sdk/node';
import { Agent } from '@mastra/core/agent';
import { MCPClient } from '@mastra/mcp';

const authfi = createMastra({
  source: await connect(), // reads AUTHFI_* variables
  waitInTool: true, // a held call waits for a person
});
// site:begin
const mcp = new MCPClient({
  servers: { authfi: authfi.mcpServer() },
});
const agent = new Agent({
  id: 'menu-writer',
  name: 'menu-writer',
  instructions: 'Write the weekly menu.',
  model: createOpenAI(authfi.openai()).chat('gpt-5-mini'),
  tools: authfi.tools(await mcp.listTools()),
});
// site:end

const { text } = await agent.generate('Plan the menu');
console.log(text);
await mcp.disconnect();
