import 'package:flutter_test/flutter_test.dart';
import 'package:zero_vpn/core/vless_parser.dart';
import 'package:zero_vpn/core/vless_config.dart';
import 'package:zero_vpn/core/xray_config_builder.dart';

const _id = '123e4567-e89b-12d3-a456-426614174000';

void main() {
  group('VlessParser', () {
    test('parses REALITY + vision link', () {
      final c = VlessParser.parse(
        'vless://$_id@example.com:443?encryption=none&flow=xtls-rprx-vision'
        '&security=reality&sni=www.example.org&fp=chrome&pbk=PUBKEY&sid=ab12&type=tcp#My%20Server',
      );
      expect(c.name, 'My Server');
      expect(c.address, 'example.com');
      expect(c.port, 443);
      expect(c.security, 'reality');
      expect(c.publicKey, 'PUBKEY');
      expect(c.shortId, 'ab12');
      expect(c.flow, 'xtls-rprx-vision');
    });

    test('parses WS + TLS link', () {
      final c = VlessParser.parse(
        'vless://$_id@h.example.com:8443?type=ws&security=tls&sni=h.example.com'
        '&path=%2Fws&host=h.example.com&alpn=h2,http/1.1#ws',
      );
      expect(c.network, 'ws');
      expect(c.path, '/ws');
      expect(c.alpn, ['h2', 'http/1.1']);
    });

    test('parses gRPC link', () {
      final c = VlessParser.parse(
        'vless://$_id@g.example.com:443?type=grpc&security=tls&serviceName=svc&mode=multi#g',
      );
      expect(c.network, 'grpc');
      expect(c.serviceName, 'svc');
      expect(c.grpcMode, 'multi');
    });

    test('rejects bad UUID, missing port, missing pbk, unsupported transport', () {
      expect(() => VlessParser.parse('vless://nope@a.com:443'), throwsA(isA<VlessParseException>()));
      expect(() => VlessParser.parse('vless://$_id@a.com'), throwsA(isA<VlessParseException>()));
      expect(() => VlessParser.parse('vless://$_id@a.com:443?security=reality'),
          throwsA(isA<VlessParseException>()));
      expect(() => VlessParser.parse('vless://$_id@a.com:443?type=kcp'),
          throwsA(isA<VlessParseException>()));
      expect(() => VlessParser.parse('vmess://abc'), throwsA(isA<VlessParseException>()));
    });

    test('toString never leaks the full UUID', () {
      final c = VlessParser.parse('vless://$_id@a.com:443#x');
      expect(c.toString().contains(_id), isFalse);
    });

    test('export round-trips', () {
      final c = VlessParser.parse(
        'vless://$_id@a.com:443?type=ws&security=tls&sni=a.com&path=%2Fx#Name',
      );
      final again = VlessParser.parse(VlessParser.toUri(c));
      expect(again.fingerprintKey, c.fingerprintKey);
      expect(again.name, c.name);
    });

    test('extractLinks finds multiple links', () {
      final t = 'a vless://$_id@a.com:443#1\nvless://$_id@b.com:443#2';
      expect(VlessParser.extractLinks(t).length, 2);
    });
  });

  group('XrayConfigBuilder', () {
    test('REALITY outbound has expected structure', () {
      final c = VlessParser.parse(
        'vless://$_id@a.com:443?security=reality&sni=s.com&pbk=K&sid=01&flow=xtls-rprx-vision#r',
      );
      final cfg = XrayConfigBuilder.build(c);
      final out = (cfg['outbounds'] as List).first as Map;
      expect(out['protocol'], 'vless');
      final stream = out['streamSettings'] as Map;
      expect(stream['security'], 'reality');
      expect((stream['realitySettings'] as Map)['publicKey'], 'K');
      final user = (((out['settings'] as Map)['vnext'] as List).first['users'] as List).first;
      expect(user['flow'], 'xtls-rprx-vision');
    });

    test('WS settings carry path and Host header', () {
      final c = VlessParser.parse(
        'vless://$_id@a.com:443?type=ws&security=tls&path=%2Fp&host=h.com#w',
      );
      final stream = ((XrayConfigBuilder.build(c)['outbounds'] as List).first as Map)['streamSettings'] as Map;
      expect((stream['wsSettings'] as Map)['path'], '/p');
      expect(((stream['wsSettings'] as Map)['headers'] as Map)['Host'], 'h.com');
    });
  });
}
