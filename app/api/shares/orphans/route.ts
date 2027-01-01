import { getStorage } from '../../../../lib/storage.ts';
import { verifyApiToken } from '../../../../lib/auth.ts';
import { sweepOrphans } from '../../../../lib/shares.ts';

export async function POST(request: Request) {
  if (!verifyApiToken(request)) {
    return new Response(JSON.stringify({ error: 'Unauthorized' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  // Only what is older than 24 hours (86,400,000 ms)
  const swept = await sweepOrphans(getStorage(), 24 * 60 * 60 * 1000);

  return new Response(
    JSON.stringify({
      sweptPrefixes: swept.prefixes,
      count: swept.prefixes.length,
      sweptFiles: swept.files,
    }),
    {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    }
  );
}
