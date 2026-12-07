import Hub.Delivery.Utf8
import Hub.Delivery.Normalize
import Hub.Delivery.Target
import Hub.Delivery.Route
import Hub.Delivery.Class
import Hub.Delivery.OciNamespace
import Hub.Delivery.Address
import Hub.Delivery.Endpoint
import Hub.Delivery.Ipv6Text
import Hub.Delivery.EndpointIdentity
import Hub.Delivery.Access
import Hub.Delivery.Http
import Hub.Delivery.HttpDate
import Hub.Delivery.EntityTag
import Hub.Delivery.Headers
import Hub.Delivery.Response
import Hub.Delivery.Placement
import Hub.Delivery.Failover
import Hub.Delivery.Redirect
import Hub.Delivery.Outbound
import Hub.Delivery.Image
import Hub.Delivery.Resolved

/-!
# Delivery: the request path

The root of the delivery kernels, in the order a request meets them.

* `Hub.Delivery.Utf8`, `Hub.Delivery.Normalize`, `Hub.Delivery.Target`:
  request-target bytes to one canonical path.
* `Hub.Delivery.Route`, `Hub.Delivery.Class`, `Hub.Delivery.OciNamespace`:
  the matched route, the capability class of the path including OCI
  distribution, and the registry an OCI repository name belongs to.
* `Hub.Delivery.Address`, `Hub.Delivery.Endpoint`, `Hub.Delivery.Ipv6Text`,
  `Hub.Delivery.EndpointIdentity`: endpoint origins, their canonical form
  and identity input, the IPv6 text round trip, and which addresses are
  globally routable.
* `Hub.Delivery.Access`: route posture against surface visibility, and
  request authorization.
* `Hub.Delivery.HttpDate`, `Hub.Delivery.EntityTag`,
  `Hub.Delivery.Headers`: header text to typed conditions, and what crosses
  the origin boundary.
* `Hub.Delivery.Http`, `Hub.Delivery.Response`: conditional and range
  evaluation and response metadata.
* `Hub.Delivery.Placement`, `Hub.Delivery.Failover`: read eligibility, the
  failover plan, and what a read opens.
* `Hub.Delivery.Redirect`: Hub-authorized redirect capabilities.
* `Hub.Delivery.Outbound`: the Hub's own outbound requests and redirects.
* `Hub.Delivery.Image`: signed image reads.
* `Hub.Delivery.Resolved`: four rules settled against their simpler
  alternatives.

## Theorems

This file states none; each module lists its own.
-/
