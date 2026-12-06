import {
  credentialMountAllowsEnvironment,
  credentialSessionAllowed,
} from './credential-access.js';
import { credentialEnvironment } from './credential-store.js';
import {
  getAgent,
  getJidsByFolder,
  getRegisteredGroup,
  isDatabaseInitialized,
  listChannelMountsByWorkspace,
} from './db.js';
import type { RegisteredGroup } from './types.js';

/** The host and container launch paths share the same fail-closed gate. */
export function credentialEnvironmentForSession(
  group: RegisteredGroup,
  agentId: string,
): Record<string, string> {
  if (
    !group.created_by ||
    !isDatabaseInitialized() ||
    !credentialSessionAllowed(getAgent(agentId)?.source_kind)
  )
    return {};
  const jids = getJidsByFolder(group.folder);
  for (const workspaceJid of jids.filter((jid) => jid.startsWith('web:'))) {
    for (const mount of listChannelMountsByWorkspace(workspaceJid)) {
      const registration = getRegisteredGroup(mount.channel_jid);
      if (
        !credentialMountAllowsEnvironment(mount.channel_jid, {
          ...group,
          ...registration,
          audience_mode: mount.audience_mode,
          activation_mode: mount.activation_mode,
        })
      )
        return {};
    }
  }
  return credentialEnvironment(group.created_by, `runner:${agentId}`);
}
