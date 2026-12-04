##! Host activation policy fragment enabling packet forwarding and trusting
##! sandbox veth interfaces (`sbx*`) in `inet aos_filter`, where `inet aos_sbx`
##! enforces default-deny across `input`, `forward`, and `output`.
{lib, ...}: {
  aos.networkPolicy = {
    forwardPolicy = lib.mkDefault "accept";
    trustedInterfaces = ["lo" "sbx*"];
  };
}
