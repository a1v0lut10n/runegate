# Reaching services behind NAT

Captured 2026-12-10.

## The idea

Runegate stands in front of a service and decides who may reach it.
It assumes the service can be reached at all. Machines on a private
network behind NAT cannot, without a mesh VPN or a tunnel run beside
Runegate.

The wish: Runegate provides that reach itself. A small agent on the
private machine keeps an outbound connection to a Runegate that is
reachable, and requests that pass Runegate's checks travel back over
it. Identity and reach would then be one thing to install, not two.

## Open

- Scope. A reverse tunnel for HTTP services is a modest addition to a
  proxy. A general mesh between machines (any port, peer to peer, NAT
  traversal) is a different and much larger product.
- Whether this belongs in Runegate or beside it. Runegate's strength
  is that it is small.
- What existing tunnels and mesh VPNs already do well enough that
  integrating with one is the better answer.

No work is planned. This is an aspiration, written down so it is not
lost.
