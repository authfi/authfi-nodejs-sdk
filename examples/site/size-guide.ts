import { createAnthropic } from '@ai-sdk/anthropic';
import { createMCPClient } from '@ai-sdk/mcp';
import { Secret } from '@authfi/sdk';
import { connect } from '@authfi/sdk/node';
import { createVercelAI } from '@authfi/sdk/vercel-ai';
import { generateText, stepCountIs } from 'ai';

const authfi = createVercelAI({
  source: await connect(), // reads AUTHFI_* variables
  approvalSecret: new Secret(process.env.APPROVAL_SECRET!),
  waitInTool: true, // a held call waits for a person
});
const steps = await authfi.exportSteps();
const mcp = await createMCPClient({
  transport: authfi.mcpTransport(),
});

// site:begin
const { text } = await generateText({
  model: createAnthropic(authfi.anthropic())(
    'claude-haiku-5-5',
  ),
  tools: authfi.tools(await mcp.tools()),
  stopWhen: stepCountIs(4),
  ...authfi.approvals(),
  telemetry: { functionId: 'size-guide' },
  prompt: 'Which size fits a 96 cm chest?',
});
// site:end
console.log(text);
await mcp.close();
await steps.shutdown(); // sends the last steps
