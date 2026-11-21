import { createOsvLookup } from '../src/advisories/osv.js';
import { createReviewer } from '../src/review/review.js';
import { ReviewError } from '../src/errors.js';

const target = process.argv[2];
if (!target) {
  console.error('Usage: npm run review:live -- npm:lodash@4.17.15');
  process.exitCode = 1;
} else {
  try {
    const report = await createReviewer(createOsvLookup())(target);
    console.log(JSON.stringify({ evidence_kind: 'local_review_not_a_telegraph_purchase', report }, null, 2));
  } catch (error) {
    console.error(JSON.stringify({ status: 'unknown', error: error instanceof ReviewError ? error.code : 'unexpected_error' }));
    process.exitCode = 1;
  }
}
