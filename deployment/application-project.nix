# Application-owned intent; runtime/provider authority is selected by infra.
let
  requiredFile = environmentVariable: {
    inherit environmentVariable;
    required = true;
  };
  optionalFile = environmentVariable: {
    inherit environmentVariable;
    required = false;
  };
in {
  apiVersion = "applications.andyl.com/v1alpha1";
  kind = "ApplicationProject";
  name = "aos-hub-hybrid";
  frameworkVersion = "v1.0.0";
  releaseGroups.native.components = ["aos-hub-native"];
  environments.staging = {
    name = "staging";
    class = "staging";
  };
  capabilities = {};
  components.aos-hub-native = {
    name = "aos-hub-native";
    kind = "cloud-run-service";
    releaseEnabled = true;
    source = {
      rootDirectory = ".";
      buildFlakeAttribute = "container-aos-hub-platform-index";
      releaseBuilder = null;
    };
    protocol = "http";
    # Private origin ingress: public traffic enters through the paired hybrid
    # Worker and reaches this Native origin over signed internal forwarding.
    public = false;
    # SQL is an authenticated external binding in infra's trusted runtime policy.
    capabilityAliases = [];
    secrets = {
      database-url = requiredFile "HUB_DATABASE_URL_FILE";
      jwt-secret = requiredFile "HUB_JWT_SECRET_FILE";
      instance-seal-key = requiredFile "AOS_HUB_SECRET_KEY_FILE";
      hybrid-ingress-key = requiredFile "HUB_HYBRID_INGRESS_KEY_FILE";
      storage-work-key = requiredFile "HUB_STORAGE_WORK_KEY_FILE";
      route-reservation-keys = requiredFile "HUB_ROUTE_RESERVATION_KEYS_FILE";
      domain-probe-signers = requiredFile "HUB_DOMAIN_PROBE_SIGNER_MANIFEST_FILE";
      release-receipt-key = requiredFile "HUB_RELEASE_RECEIPT_KEY_FILE";
      channel-receipt-key = requiredFile "HUB_CHANNEL_RECEIPT_KEY_FILE";
      release-publication-keys = requiredFile "HUB_RELEASE_PUBLICATION_KEYS_FILE";
      qualification-keys = requiredFile "HUB_QUALIFICATION_KEYS_FILE";
      direct-upload-acceptance = optionalFile "HUB_DIRECT_UPLOAD_ACCEPTANCE_FILE";
      direct-upload-review-keys = optionalFile "HUB_DIRECT_UPLOAD_REVIEW_KEYS_FILE";
      direct-upload-guard-key = optionalFile "HUB_DIRECT_UPLOAD_GUARD_KEY_FILE";
    };
    environments.staging = {
      target = "gcp-cloud-run";
      enabled = true;
      endpoints.origin = {
        hosts = ["aos-hybrid-origin.staging.andyl.org"];
        paths = ["/*"];
        protection = "private-origin";
        rateLimitProfile = null;
      };
      regions = ["us-central1"];
      resourceProfile = "hub-staging";
      rolloutProfile = "staging";
      scheduledInvocations = {};
      runtimeEnvironment = {
        HUB_TOPOLOGY = "hybrid";
        HUB_LISTEN = "0.0.0.0:8080";
        HUB_ROOT = "/tmp/aos-hub";
        HUB_EXTERNAL_URL = "https://aos-hybrid.staging.andyl.org";
        # Dedicated Worker storage-executor/probe hostname distinct from the
        # public control-plane origin so readiness checks never recurse into Native.
        HUB_HYBRID_WORKER_URL = "https://aos-hybrid-worker.staging.andyl.org";
        HUB_HYBRID_ORIGIN_URL = "https://aos-hybrid-origin.staging.andyl.org";
        HUB_HYBRID_UPLOAD_MODE = "direct";
        HUB_DEPLOYMENT_ID = "aos-hub-hybrid-staging";
        HUB_DNS_JSON_ENDPOINT = "https://dns.google/resolve";
        HUB_RELEASE_RECEIPT_KEY_ID = "aos-hub-hybrid-staging-release-receipt-v1";
        HUB_CHANNEL_RECEIPT_KEY_ID = "aos-hub-hybrid-staging-channel-receipt-v1";
        HUB_OCI_PULL_ENABLED = "true";
        HUB_OCI_PUSH_ENABLED = "true";
        HUB_OCI_VERIFIED_PUBLICATION_ENABLED = "true";
        HUB_OCI_ADMINISTRATION_ENABLED = "true";
        HUB_OCI_GC_ENABLED = "true";
      };
    };
  };
}
