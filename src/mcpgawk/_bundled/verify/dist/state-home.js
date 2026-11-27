/**
 * Where mcpgawk keeps its own state, for the engine: the twin of src/mcpgawk/state_home.py.
 *
 * `MCPGAWK_STATE_HOME` names a folder that stands in for the home for mcpgawk's OWN state only
 * (`<it>/.gawk/...`). Two runtimes share those files, and an override only one of them respects
 * is not an override: the Python side and this one must agree on the name and on the order
 * (a per-file variable such as GAWK_BEHAVIOUR_PROFILE first, then this, then the home).
 *
 * Not for the licence binding, which hashes the real home (license.ts).
 */
import { homedir } from "node:os";
import { join, resolve } from "node:path";
export const STATE_HOME_ENV = "MCPGAWK_STATE_HOME";
/** The folder standing in for the home. Absolute when overridden, as on the Python side. */
export function stateHome() {
    const root = process.env[STATE_HOME_ENV];
    return root ? resolve(root) : homedir();
}
/** `~/.gawk`: observed behaviour, the licence key file and its cache. */
export function gawkDir() {
    return join(stateHome(), ".gawk");
}
//# sourceMappingURL=state-home.js.map