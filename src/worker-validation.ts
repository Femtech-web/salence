import { z } from 'zod';

// Run before importing schemas: short Free-tier requests should not pay for
// lazy validator code generation. Keep all normal runtime validation enabled.
z.config({ jitless: true });
