import 'vless_config.dart';

final _uuidRe = RegExp(
  r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$',
);
final _hexRe = RegExp(r'^[0-9a-fA-F]{0,16}$');

const _networks = {'tcp', 'ws', 'grpc'};
const _securities = {'none', 'tls', 'reality'};

class VlessParser {
  /// True when the text starts with vless:// (after trimming).
  static bool looksLikeVless(String text) => text.trim().toLowerCase().startsWith('vless://');

  /// Extracts every vless:// link from free text (clipboard, subscription dumps).
  static List<String> extractLinks(String text) => RegExp(r'vless://[^\s]+', caseSensitive: false)
      .allMatches(text)
      .map((m) => m.group(0)!)
      .toList();

  /// Parses a vless:// URI. Throws [VlessParseException] on invalid input.
  /// Missing credentials are never invented.
  static VlessConfig parse(String input) {
    final raw = input.trim();
    if (!looksLikeVless(raw)) {
      throw const VlessParseException('Not a vless:// link');
    }

    final Uri uri;
    try {
      uri = Uri.parse(raw);
    } on FormatException {
      throw const VlessParseException('Link is malformed');
    }

    final uuid = uri.userInfo;
    if (!_uuidRe.hasMatch(uuid)) {
      throw const VlessParseException('Invalid or missing UUID');
    }
    final address = uri.host;
    if (address.isEmpty) {
      throw const VlessParseException('Missing server address');
    }
    if (!uri.hasPort || uri.port < 1 || uri.port > 65535) {
      throw const VlessParseException('Invalid or missing port');
    }

    final q = uri.queryParameters;
    String g(String k) => (q[k] ?? '').trim();

    final network = g('type').isEmpty ? 'tcp' : g('type').toLowerCase();
    if (!_networks.contains(network)) {
      throw VlessParseException('Unsupported transport "$network" (supported: tcp, ws, grpc)');
    }
    final security = g('security').isEmpty ? 'none' : g('security').toLowerCase();
    if (!_securities.contains(security)) {
      throw VlessParseException('Unsupported security "$security"');
    }

    final pbk = g('pbk');
    final sid = g('sid');
    if (security == 'reality') {
      if (pbk.isEmpty) throw const VlessParseException('REALITY requires a public key (pbk)');
      if (!_hexRe.hasMatch(sid)) throw const VlessParseException('REALITY short ID must be hex');
    }

    final encryption = g('encryption').isEmpty ? 'none' : g('encryption');
    final alpn = g('alpn').isEmpty
        ? <String>[]
        : g('alpn').split(',').map((e) => e.trim()).where((e) => e.isNotEmpty).toList();

    // Uri.fragment is not percent-decoded, so decode the server name ourselves.
    String decodedFragment;
    try {
      decodedFragment = Uri.decodeComponent(uri.fragment).trim();
    } catch (_) {
      decodedFragment = uri.fragment.trim();
    }
    final name = decodedFragment.isEmpty ? '$address:${uri.port}' : decodedFragment;

    return VlessConfig(
      name: name,
      uuid: uuid,
      address: address,
      port: uri.port,
      encryption: encryption,
      network: network,
      security: security,
      sni: g('sni'),
      fingerprint: g('fp'),
      publicKey: pbk,
      shortId: sid,
      spiderX: g('spx'),
      flow: g('flow'),
      path: g('path'),
      host: g('host'),
      alpn: alpn,
      serviceName: g('serviceName'),
      grpcMode: g('mode') == 'multi' ? 'multi' : 'gun',
      allowInsecure: g('allowInsecure') == '1' || g('allowInsecure') == 'true',
    );
  }

  /// Rebuilds a shareable vless:// link (used for export).
  static String toUri(VlessConfig c) {
    final params = <String, String>{
      'encryption': c.encryption,
      'type': c.network,
      'security': c.security,
      if (c.sni.isNotEmpty) 'sni': c.sni,
      if (c.fingerprint.isNotEmpty) 'fp': c.fingerprint,
      if (c.publicKey.isNotEmpty) 'pbk': c.publicKey,
      if (c.shortId.isNotEmpty) 'sid': c.shortId,
      if (c.spiderX.isNotEmpty) 'spx': c.spiderX,
      if (c.flow.isNotEmpty) 'flow': c.flow,
      if (c.path.isNotEmpty) 'path': c.path,
      if (c.host.isNotEmpty) 'host': c.host,
      if (c.alpn.isNotEmpty) 'alpn': c.alpn.join(','),
      if (c.serviceName.isNotEmpty) 'serviceName': c.serviceName,
      if (c.network == 'grpc') 'mode': c.grpcMode,
    };
    final host = c.address.contains(':') ? '[${c.address}]' : c.address;
    final query = params.entries
        .map((e) => '${e.key}=${Uri.encodeQueryComponent(e.value)}')
        .join('&');
    return 'vless://${c.uuid}@$host:${c.port}?$query#${Uri.encodeComponent(c.name)}';
  }
}
