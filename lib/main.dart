import 'package:flutter/material.dart';
import 'core/vless_parser.dart';
import 'core/vless_config.dart';

void main() => runApp(const ZeroVpnApp());

class ZeroVpnApp extends StatelessWidget {
  const ZeroVpnApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'ZERO VPN',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        brightness: Brightness.dark,
        scaffoldBackgroundColor: Colors.black,
        colorScheme: const ColorScheme.dark(primary: Color(0xFFE50914)),
        useMaterial3: true,
      ),
      home: const ImportPreviewPage(),
    );
  }
}

/// Stage 1 screen: paste a vless:// link and preview the parsed config.
/// The connect engine and full UI arrive in later stages.
class ImportPreviewPage extends StatefulWidget {
  const ImportPreviewPage({super.key});

  @override
  State<ImportPreviewPage> createState() => _ImportPreviewPageState();
}

class _ImportPreviewPageState extends State<ImportPreviewPage> {
  final _ctrl = TextEditingController();
  VlessConfig? _config;
  String? _error;

  void _parse() {
    try {
      setState(() {
        _config = VlessParser.parse(_ctrl.text);
        _error = null;
      });
    } on VlessParseException catch (e) {
      setState(() {
        _config = null;
        _error = e.message;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = _config;
    return Scaffold(
      appBar: AppBar(title: const Text('ZERO VPN')),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: ListView(
          children: [
            TextField(
              controller: _ctrl,
              maxLines: 4,
              decoration: const InputDecoration(
                border: OutlineInputBorder(),
                hintText: 'Paste vless:// link',
              ),
            ),
            const SizedBox(height: 12),
            FilledButton(onPressed: _parse, child: const Text('Preview')),
            if (_error != null)
              Padding(
                padding: const EdgeInsets.only(top: 12),
                child: Text(_error!, style: const TextStyle(color: Colors.redAccent)),
              ),
            if (c != null) ...[
              const SizedBox(height: 16),
              _row('Name', c.name),
              _row('Address', '${c.address}:${c.port}'),
              _row('UUID', c.maskedUuid),
              _row('Transport', c.network),
              _row('Security', c.security),
              if (c.sni.isNotEmpty) _row('SNI', c.sni),
              if (c.flow.isNotEmpty) _row('Flow', c.flow),
            ],
          ],
        ),
      ),
    );
  }

  Widget _row(String k, String v) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 4),
        child: Row(children: [
          SizedBox(width: 90, child: Text(k, style: const TextStyle(color: Colors.white54))),
          Expanded(child: Text(v)),
        ]),
      );
}
