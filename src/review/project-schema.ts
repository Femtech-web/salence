import { z } from 'zod';
import { packageSchema } from './packages.js';

const id = z.string().regex(/^[a-z][a-z0-9_-]{0,39}$/);
const reference = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/);
const exposure = z.object({
  environment: z.enum(['production', 'development', 'test', 'unknown']),
  network: z.enum(['internet', 'internal', 'none', 'unknown']),
  usage: z.enum(['runtime', 'build', 'test', 'unknown']),
  reachability: z.enum(['reported_reachable', 'reported_not_reachable', 'unknown']),
  observed_at: z.string().datetime(), evidence_ref: reference,
}).strict();
export const projectSchema = z.object({
  kind: z.literal('project_triage'),
  assets: z.array(z.object({ id, package: packageSchema, exposure }).strict()).min(1).max(10),
  // Exact selection avoids silently enriching an arbitrary subset of findings.
  // Omit to enrich all matched CVEs if <=5; otherwise refuse and require choice.
  context_cves: z.array(z.string().regex(/^CVE-\d{4}-\d{4,}$/)).min(1).max(5).refine((xs) => new Set(xs).size === xs.length).optional(),
  incidents: z.array(z.object({ id, asset_ids: z.array(id).min(1).max(10),
    category: z.enum(['availability', 'security_alert']), state: z.enum(['reported', 'resolved']),
    observed_at: z.string().datetime(), evidence_ref: reference,
  }).strict()).max(10).default([]),
}).strict().superRefine((project, ctx) => {
  const ids = new Set(project.assets.map((a) => a.id));
  if (ids.size !== project.assets.length || new Set(project.incidents.map((i) => i.id)).size !== project.incidents.length) ctx.addIssue({ code: 'custom', message: 'Asset and incident identifiers must be unique.' });
  if (project.incidents.some((i) => new Set(i.asset_ids).size !== i.asset_ids.length || i.asset_ids.some((a) => !ids.has(a)))) ctx.addIssue({ code: 'custom', message: 'Incident references must name unique supplied assets.' });
});
export type ProjectTarget = z.infer<typeof projectSchema>;
