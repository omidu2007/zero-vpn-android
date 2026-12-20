import 'vless_config.dart';

/// Builds an Xray-core JSON config (as a Map) from a [VlessConfig].
/// Inbound is a local SOCKS5 on 127.0.0.1 that the Android tun2socks layer feeds.
class XrayConfigBuilder {
  static const int socksPort = 10808;

  static Map<String, dynamic> build(
    VlessConfig c, {
    List<String> dnsServers = const ['1.1.1.1', '8.8.8.8'],
    bool enableIpv6 = false,
    String logLevel = 'warning',
  }) {
    return {
      'log': {'loglevel': logLevel},
      'dns': {
        'servers': dnsServers,
        'queryStrategy': enableIpv6 ? 'UseIP' : 'UseIPv4',
      },
      'inbounds': [
        {
          'tag': 'socks-in',
          'listen': '127.0.0.1',
          'port': socksPort,
          'protocol': 'socks',
          'settings': {'udp': true, 'auth': 'noauth'},
          'sniffing': {
            'enabled': true,
            'destOverride': ['http', 'tls', 'quic'],
            'routeOnly': true,
          },
        },
      ],
      'outbounds': [
        _proxyOutbound(c),
        {'tag': 'direct', 'protocol': 'freedom'},
        {'tag': 'block', 'protocol': 'blackhole'},
      ],
      'routing': {
        'domainStrategy': 'IPIfNonMatch',
        'rules': [
          {'type': 'field', 'inboundTag': ['socks-in'], 'outboundTag': 'proxy'},
        ],
      },
    };
  }

  static Map<String, dynamic> _proxyOutbound(VlessConfig c) {
    final user = <String, dynamic>{
      'id': c.uuid,
      'encryption': c.encryption.isEmpty ? 'none' : c.encryption,
      if (c.flow.isNotEmpty) 'flow': c.flow,
    };
    return {
      'tag': 'proxy',
      'protocol': 'vless',
      'settings': {
        'vnext': [
          {
            'address': c.address,
            'port': c.port,
            'users': [user],
          },
        ],
      },
      'streamSettings': _stream(c),
    };
  }

  static Map<String, dynamic> _stream(VlessConfig c) {
    final s = <String, dynamic>{'network': c.network, 'security': c.security};

    if (c.security == 'tls') {
      s['tlsSettings'] = {
        if (c.sni.isNotEmpty) 'serverName': c.sni,
        if (c.fingerprint.isNotEmpty) 'fingerprint': c.fingerprint,
        if (c.alpn.isNotEmpty) 'alpn': c.alpn,
        'allowInsecure': c.allowInsecure,
      };
    } else if (c.security == 'reality') {
      s['realitySettings'] = {
        'serverName': c.sni,
        'fingerprint': c.fingerprint.isEmpty ? 'chrome' : c.fingerprint,
        'publicKey': c.publicKey,
        'shortId': c.shortId,
        if (c.spiderX.isNotEmpty) 'spiderX': c.spiderX,
      };
    }

    switch (c.network) {
      case 'ws':
        s['wsSettings'] = {
          'path': c.path.isEmpty ? '/' : c.path,
          if (c.host.isNotEmpty) 'headers': {'Host': c.host},
        };
        break;
      case 'grpc':
        s['grpcSettings'] = {
          'serviceName': c.serviceName,
          'multiMode': c.grpcMode == 'multi',
        };
        break;
      default:
        break;
    }
    return s;
  }
}
