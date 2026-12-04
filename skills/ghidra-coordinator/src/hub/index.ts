// Entry points of the hub module (#161). Signatures are part of the contract.
export {hubCommands} from './commands.js';
/**
 * Returns a client for the configured hub. Mode local: connects, else starts it (OS autostart registration first,
 * else detached `hub run`) and waits. Mode remote: connects or fails with 'hub.unavailable'.
 */
export {connectHub} from './client.js';
