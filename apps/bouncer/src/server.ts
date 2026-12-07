import handler from "@tanstack/react-start/server-entry";

export { AppDO, AuditLogDO, MembershipDO, OrgDO, RegistryDO, UserDO } from "./do";

export default {
  fetch(request: Request) {
    return handler.fetch(request);
  },
};
