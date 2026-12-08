import 'package:flutter/material.dart';
import 'package:mobile/core/api/nexus_api_client.dart';

class SettingsScreen extends StatefulWidget {
  final NexusApiClient api;
  final String baseUrl;
  final String apiKey;
  final Future<void> Function(String url, String key) onSaveCredentials;
  final Future<void> Function() onResetCredentials;

  const SettingsScreen({
    super.key,
    required this.api,
    required this.baseUrl,
    required this.apiKey,
    required this.onSaveCredentials,
    required this.onResetCredentials,
  });

  @override
  State<SettingsScreen> createState() => _SettingsScreenState();
}

class _SettingsScreenState extends State<SettingsScreen> {
  late final TextEditingController _urlController;
  late final TextEditingController _keyController;
  bool _obscureKey = true;
  bool _testing = false;
  String? _statusMessage;
  bool? _statusOk;

  @override
  void initState() {
    super.initState();
    _urlController = TextEditingController(text: widget.baseUrl);
    _keyController = TextEditingController(text: widget.apiKey);
  }

  @override
  void dispose() {
    _urlController.dispose();
    _keyController.dispose();
    super.dispose();
  }

  Future<void> _save() async {
    await widget.onSaveCredentials(_urlController.text.trim(), _keyController.text.trim());
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      const SnackBar(content: Text('Connection settings saved securely.')),
    );
  }

  Future<void> _testConnection() async {
    await widget.onSaveCredentials(_urlController.text.trim(), _keyController.text.trim());
    setState(() {
      _testing = true;
      _statusMessage = null;
      _statusOk = null;
    });
    try {
      final res = await widget.api.checkReadiness();
      if (!mounted) return;
      setState(() {
        _testing = false;
        _statusOk = true;
        _statusMessage =
            'Connected (${res['status'] ?? 'ready'}, schema: ${res['schema_revision'] ?? 'unknown'})';
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _testing = false;
        _statusOk = false;
        _statusMessage = e.toString();
      });
    }
  }

  Future<void> _resetKey() async {
    await widget.onResetCredentials();
    if (!mounted) return;
    _keyController.clear();
    setState(() {
      _statusMessage = 'Stored API key cleared.';
      _statusOk = null;
    });
  }

  @override
  Widget build(BuildContext context) {
    final hasKey = _keyController.text.trim().isNotEmpty;
    return Scaffold(
      appBar: AppBar(title: const Text('Settings & Security')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          TextField(
            controller: _urlController,
            decoration: const InputDecoration(
              labelText: 'Backend API URL',
              hintText: 'https://your-nexus-host/api/v1',
              border: OutlineInputBorder(),
            ),
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _keyController,
            obscureText: _obscureKey,
            decoration: InputDecoration(
              labelText: 'NEXUS API Key',
              border: const OutlineInputBorder(),
              suffixIcon: IconButton(
                icon: Icon(_obscureKey ? Icons.visibility : Icons.visibility_off),
                onPressed: () => setState(() => _obscureKey = !_obscureKey),
              ),
            ),
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: FilledButton.icon(
                  onPressed: _save,
                  icon: const Icon(Icons.save),
                  label: const Text('Save'),
                ),
              ),
              const SizedBox(width: 8),
              Expanded(
                child: OutlinedButton.icon(
                  onPressed: _testing ? null : _testConnection,
                  icon: const Icon(Icons.wifi_tethering),
                  label: Text(_testing ? 'Testing...' : 'Test Connection'),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          TextButton.icon(
            onPressed: _resetKey,
            icon: const Icon(Icons.delete_outline),
            label: const Text('Reset Stored API Key'),
          ),
          if (_statusMessage != null) ...[
            const SizedBox(height: 8),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(12),
                child: Row(
                  children: [
                    Icon(
                      _statusOk == true
                          ? Icons.check_circle
                          : _statusOk == false
                              ? Icons.error_outline
                              : Icons.info_outline,
                      color: _statusOk == true
                          ? Colors.green
                          : _statusOk == false
                              ? Colors.redAccent
                              : null,
                    ),
                    const SizedBox(width: 8),
                    Expanded(child: Text(_statusMessage!)),
                  ],
                ),
              ),
            ),
          ],
          const SizedBox(height: 20),
          const Text('Diagnostics (Non-Secret)', style: TextStyle(fontWeight: FontWeight.bold)),
          const SizedBox(height: 8),
          Card(
            child: Column(
              children: [
                const ListTile(
                  title: Text('App Version'),
                  trailing: Text('0.4.0'),
                ),
                const ListTile(
                  title: Text('Credential Storage'),
                  trailing: Text('flutter_secure_storage'),
                ),
                ListTile(
                  title: const Text('API Key Configured'),
                  trailing: Text(hasKey ? 'Yes' : 'No'),
                ),
                const ListTile(
                  title: Text('Release Network Policy'),
                  trailing: Text('HTTPS Enforced'),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}
