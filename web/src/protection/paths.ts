/**
 * Where things live under Protection. Monitoring and the firewall are one section: a contract is
 * watched (the monitor only) or guarded (the guard and its services as well), and both kinds of
 * drill sit side by side.
 */
export const PROTECTION = "/protection";
export const monitorPath = (id: string) => `${PROTECTION}/monitor/${id}`;
export const drillPath = (id: string) => `${PROTECTION}/drill/${id}`;
export const guardPath = (address: string) => `${PROTECTION}/guard/${address.toLowerCase()}`;
