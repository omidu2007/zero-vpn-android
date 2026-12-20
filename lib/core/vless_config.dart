/// Parsed VLESS server configuration. Credentials are never printed by toString().
class VlessConfig {
  final String name;
  final String uuid;
  final String address;
  final int port;
  final String encryption; // VLESS encryption, normally "none"
  final String network; // tcp | ws | grpc
  final String security; // none | tls | reality
  final String sni;
  final String fingerprint;
  final String publicKey; // REALITY pbk
  final String shortId; // REALITY sid
  final String spiderX; // REALITY spx
  final String flow; // e.g. xtls-rprx-vision
  final String path; // ws path
  final String host; // ws Host header
  final List<String> alpn;
  final String serviceName; // grpc
  final String grpcMode; // gun | multi
  final bool allowInsecure;

  const VlessConfig({
    required this.name,
    required this.uuid,
    required this.address,
    required this.port,
    this.encryption = 'none',
    this.network = 'tcp',
    this.security = 'none',
    this.sni = '',
    this.fingerprint = '',
    this.publicKey = '',
    this.shortId = '',
    this.spiderX = '',
    this.flow = '',
    this.path = '',
    this.host = '',
    this.alpn = const [],
    this.serviceName = '',
    this.grpcMode = 'gun',
    this.allowInsecure = false,
  });

  /// Identity used for duplicate detection (name is ignored).
  String get fingerprintKey =>
      [uuid.toLowerCase(), address.toLowerCase(), port, network, security, sni, path, serviceName]
          .join('|');

  String get maskedUuid =>
      uuid.length < 8 ? '****' : '${uuid.substring(0, 4)}••••${uuid.substring(uuid.length - 4)}';

  @override
  String toString() => 'VlessConfig($name, $address:$port, $network/$security, uuid=$maskedUuid)';
}

class VlessParseException implements Exception {
  final String message;
  const VlessParseException(this.message);
  @override
  String toString() => 'VlessParseException: $message';
}
