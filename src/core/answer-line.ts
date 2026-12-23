import { redact } from './logger.js';

/** The shortest sent value that is taken out of an answer: shorter ones are words, not credentials. */
const MIN_SECRET = 6;
const SECRET_HEADERS = [
  'authorization',
  'dpop',
  'oauth-client-attestation',
  'oauth-client-attestation-pop',
  'cookie',
];
// eslint-disable-next-line no-control-regex -- control characters are what this removes
const CONTROL = /[\u0000-\u001f\u007f-\u009f]+/g;

function isJson(text: string): boolean {
  const start = text.trimStart();
  if (start.startsWith('{') || start.startsWith('[')) return true;
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}

function stringsIn(value: unknown, into: string[], depth = 0): void {
  if (typeof value === 'string') into.push(value);
  else if (depth < 4 && typeof value === 'object' && value !== null)
    for (const v of Object.values(value)) stringsIn(v, into, depth + 1);
}

/** Every value this request sent that an answer could repeat, as sent and percent-encoded, longest first. */
function sentValues(headers: Headers, body: string | URLSearchParams | undefined): string[] {
  const values: string[] = [];
  for (const name of SECRET_HEADERS) {
    const v = headers.get(name);
    if (v !== null) values.push(v, v.slice(v.indexOf(' ') + 1));
  }
  if (body instanceof URLSearchParams) values.push(...body.values());
  else if (body !== undefined) {
    try {
      stringsIn(JSON.parse(body), values);
    } catch {
      values.push(...new URLSearchParams(body).values());
    }
  }
  const forms = values
    .filter((v) => v.length >= MIN_SECRET)
    .flatMap((v) => [v, encodeURIComponent(v), new URLSearchParams({ v }).toString().slice(2)]);
  return [...new Set(forms)].sort((a, b) => b.length - a.length);
}

/**
 * What an error answer said, safe to put in an error: for a status of 400 or more, its first line with
 * everything this request sent and every token taken out; a JSON answer is only named. Empty otherwise.
 */
export function answerLine(
  status: number,
  answer: Uint8Array,
  sentHeaders: Headers,
  sentBody: string | URLSearchParams | undefined,
): string {
  if (status < 400 || answer.length === 0) return '';
  let text = new TextDecoder().decode(answer);
  if (isJson(text)) return 'a JSON answer';
  for (const value of sentValues(sentHeaders, sentBody)) text = text.split(value).join('[redacted]');
  const [first = ''] = redact(text).trim().split('\n', 1);
  return first.replace(CONTROL, ' ').trim().slice(0, 200);
}

/**
 * What to tell a developer about a 403 that is a web page from the network in front of AuthFi; undefined for
 * any other answer. AuthFi puts `X-Request-Id` on its own answers, including a model provider's page it passes on.
 */
export function stoppedInFront(status: number, headers: Headers): string | undefined {
  const ray = headers.get('cf-ray');
  const [media = ''] = (headers.get('content-type') ?? '').split(';', 1);
  if (
    status !== 403 ||
    ray === null ||
    headers.has('x-request-id') ||
    media.trim().toLowerCase() !== 'text/html'
  )
    return undefined;
  const words = 'the request was stopped in front of AuthFi, before it reached the service';
  // The reference comes from a header and goes into logs: quoted only when it looks like one.
  return /^[A-Za-z0-9-]{1,64}$/.test(ray) ? `${words}; reference ${ray}` : words;
}
