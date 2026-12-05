import { createHash } from 'node:crypto';
import { CliError } from '@eyeauras/cli-factory';

export const stable = (value: unknown): string => JSON.stringify(value, (_key, item) =>
  item && typeof item === 'object' && !Array.isArray(item)
    ? Object.fromEntries(Object.entries(item).sort(([a], [b]) => a.localeCompare(b))) : item);
export const digest = (value: unknown) => createHash('sha256').update(stable(value)).digest('hex');
export function fail(code: string, message: string, result?: unknown): never {
  throw new CliError(message, { code: `coordinator.${code}`, ...(result === undefined ? {} : { result }) });
}
export function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('invalid', 'Expected a JSON object.');
  return value as Record<string, unknown>;
}
export function text(value: unknown, max = 512): string {
  if (typeof value !== 'string' || !value.length || value.length > max || /[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(value))
    fail('invalid', 'Expected a bounded non-empty string.');
  return value;
}
/**
 * A validated identifier. `option` names the command-line option it came from, so a refusal says which value was
 * wrong and shows it: a caller's script that passes the wrong variable sees what it actually sent. The value appears only
 * in the message, which Factory redacts; the structured result names the option alone.
 */
export function id(value: unknown, option?: string): string {
  if (option && typeof value === 'string' && value.length > 128)
    fail('invalid', `${option} is longer than 128 characters.`, {option});
  const result = text(value, 128);
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(result))
    fail('invalid', `${option ?? 'ID'} must use letters, digits, dot, underscore or hyphen; received ${JSON.stringify(result)}.`, option ? {option} : undefined);
  return result;
}
