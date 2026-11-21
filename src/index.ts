import { buildApp } from './http/app.js';
import { modelConfigFromEnv } from './models/chat.js';

const port = Number(process.env.PORT ?? '3101');
if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PORT must be an integer from 1 to 65535.');
const app = await buildApp({ models: modelConfigFromEnv(process.env) });
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => { void app.close(); });
}
await app.listen({ host: process.env.HOST ?? '127.0.0.1', port });
console.log(JSON.stringify({ event: 'listening', port, service: 'salence' }));
