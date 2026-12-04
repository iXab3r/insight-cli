// Entry points of the hub module (#161). Stub until agent A implements it; signatures are part of the contract.
import type {CommandContext,CommandDefinition} from '@eyeauras/cli-factory';
import type {HubClient} from './contract.js';
/** `insight-cli hub ...` command tree (run, status, stop, config, service install|uninstall|status). */
export function hubCommands():CommandDefinition{throw new Error('hub: not implemented');}
/**
 * Returns a client for the configured hub. Mode local: connects, else starts it (OS autostart registration first,
 * else detached `hub run`) and waits. Mode remote: connects or fails with 'hub.unavailable'.
 */
export async function connectHub(_c:CommandContext):Promise<HubClient>{throw new Error('hub: not implemented');}
