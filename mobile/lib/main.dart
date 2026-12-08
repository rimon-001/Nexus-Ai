import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_tts/flutter_tts.dart';
import 'package:http/http.dart' as http;
import 'package:image_picker/image_picker.dart';
import 'package:shared_preferences/shared_preferences.dart';
import 'package:speech_to_text/speech_to_text.dart';
import 'package:url_launcher/url_launcher.dart';
import 'package:mobile/core/api/nexus_api_client.dart';
import 'package:mobile/features/contacts/contacts_screen.dart';
import 'package:mobile/features/conversations/conversations_screen.dart';
import 'package:mobile/features/memory/memory_screen.dart';
import 'package:mobile/features/settings/settings_screen.dart';

typedef ApiKeyReader = Future<String?> Function();
typedef ApiKeyWriter = Future<void> Function(String value);
typedef ExternalUrlLauncher = Future<bool> Function(Uri uri);

void main() {
  runApp(const NexusApp());
}

class NexusApp extends StatelessWidget {
  final http.Client? httpClient;
  final ApiKeyReader? apiKeyReader;
  final ApiKeyWriter? apiKeyWriter;
  final ExternalUrlLauncher? urlLauncher;
  final bool enableVoicePlugins;
  final String? initialBaseUrl;
  final String? initialApiKey;

  const NexusApp({
    super.key,
    this.httpClient,
    this.apiKeyReader,
    this.apiKeyWriter,
    this.urlLauncher,
    this.enableVoicePlugins = true,
    this.initialBaseUrl,
    this.initialApiKey,
  });

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'NEXUS AI',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF00E5FF),
          brightness: Brightness.dark,
        ),
        useMaterial3: true,
      ),
      home: NexusDashboard(
        httpClient: httpClient,
        apiKeyReader: apiKeyReader,
        apiKeyWriter: apiKeyWriter,
        urlLauncher: urlLauncher,
        enableVoicePlugins: enableVoicePlugins,
        initialBaseUrl: initialBaseUrl,
        initialApiKey: initialApiKey,
      ),
    );
  }
}

class NexusDashboard extends StatefulWidget {
  final http.Client? httpClient;
  final ApiKeyReader? apiKeyReader;
  final ApiKeyWriter? apiKeyWriter;
  final ExternalUrlLauncher? urlLauncher;
  final bool enableVoicePlugins;
  final String? initialBaseUrl;
  final String? initialApiKey;

  const NexusDashboard({
    super.key,
    this.httpClient,
    this.apiKeyReader,
    this.apiKeyWriter,
    this.urlLauncher,
    this.enableVoicePlugins = true,
    this.initialBaseUrl,
    this.initialApiKey,
  });

  @override
  State<NexusDashboard> createState() => _NexusDashboardState();
}

class _NexusDashboardState extends State<NexusDashboard> {
  static const String _defaultApiUrl = String.fromEnvironment(
    'API_URL',
    defaultValue: 'http://127.0.0.1:8000/api/v1',
  );
  static const String _defaultApiKey = String.fromEnvironment(
    'NEXUS_API_KEY',
    defaultValue: '',
  );
  static const String _secureKeyName = 'nexus_api_key';

  final FlutterSecureStorage _secureStorage = const FlutterSecureStorage();
  late final http.Client _client;
  late final NexusApiClient _api;
  int _selectedTabIndex = 0;
  String? _activeConversationId;
  String? _activeConversationTitle;
  late String _baseUrl;
  late String _apiKey;

  final TextEditingController _controller = TextEditingController();
  final TextEditingController _clarifyController = TextEditingController();
  final SpeechToText _speech = SpeechToText();
  final ImagePicker _picker = ImagePicker();
  final FlutterTts _tts = FlutterTts();

  bool _loading = false;
  bool _speechReady = false;
  bool _isListening = false;
  bool _voiceReplyEnabled = true;
  String _localeId = 'en_US';
  String? _error;

  List<dynamic> _tasks = [];
  Map<String, dynamic>? _selectedTask;
  List<dynamic> _selectedSteps = [];
  List<dynamic> _selectedEvents = [];

  @override
  void initState() {
    super.initState();
    _client = widget.httpClient ?? http.Client();
    _baseUrl = widget.initialBaseUrl ?? _defaultApiUrl;
    _apiKey = widget.initialApiKey ?? _defaultApiKey;
    _api = NexusApiClient(
      client: _client,
      baseUrlProvider: () => _baseUrl,
      apiKeyProvider: () => _apiKey,
    );
    _initApp();
  }

  @override
  void dispose() {
    _controller.dispose();
    _clarifyController.dispose();
    if (widget.httpClient == null) {
      _client.close();
    }
    super.dispose();
  }

  Map<String, String> _headers({bool json = false}) => {
        if (json) 'Content-Type': 'application/json',
        if (_apiKey.isNotEmpty) 'X-NEXUS-KEY': _apiKey,
      };

  Future<String?> _readStoredApiKey() async {
    if (widget.apiKeyReader != null) {
      return widget.apiKeyReader!();
    }
    try {
      return await _secureStorage.read(key: _secureKeyName);
    } catch (_) {
      return null;
    }
  }

  Future<void> _writeStoredApiKey(String value) async {
    if (widget.apiKeyWriter != null) {
      await widget.apiKeyWriter!(value);
      return;
    }
    try {
      await _secureStorage.write(key: _secureKeyName, value: value);
    } catch (_) {}
  }

  Future<void> _saveCredentialsFromSettings(String url, String key) async {
    final cleanedUrl = url.trim().replaceAll(RegExp(r'/+$'), '');
    final prefs = await SharedPreferences.getInstance();
    if (cleanedUrl.isNotEmpty) {
      await prefs.setString('nexus_api_url', cleanedUrl);
    }
    await _writeStoredApiKey(key.trim());
    if (!mounted) return;
    setState(() {
      if (cleanedUrl.isNotEmpty) _baseUrl = cleanedUrl;
      _apiKey = key.trim();
    });
    _fetchTasks();
  }

  Future<void> _resetCredentialsFromSettings() async {
    await _writeStoredApiKey('');
    if (!mounted) return;
    setState(() {
      _apiKey = '';
    });
  }

  Future<bool> _launchExternal(Uri uri) async {
    if (widget.urlLauncher != null) {
      return widget.urlLauncher!(uri);
    }
    return launchUrl(uri, mode: LaunchMode.externalApplication);
  }

  bool _isCleartextRemoteUrl(String url) {
    final uri = Uri.tryParse(url);
    if (uri == null || uri.scheme != 'http') return false;
    final host = uri.host;
    return host != 'localhost' &&
        host != '127.0.0.1' &&
        host != '10.0.2.2' &&
        !host.startsWith('192.168.') &&
        !host.startsWith('10.');
  }

  Future<void> _initApp() async {
    final prefs = await SharedPreferences.getInstance();
    final savedUrl = prefs.getString('nexus_api_url');
    String? savedKey = await _readStoredApiKey();

    // One-time migration from legacy plaintext SharedPreferences to secure storage
    final legacyKey = prefs.getString(_secureKeyName);
    if ((savedKey == null || savedKey.trim().isEmpty) &&
        legacyKey != null &&
        legacyKey.trim().isNotEmpty) {
      savedKey = legacyKey.trim();
      await _writeStoredApiKey(savedKey);
      await prefs.remove(_secureKeyName);
    } else if (legacyKey != null) {
      await prefs.remove(_secureKeyName);
    }

    if (!mounted) return;
    setState(() {
      if (widget.initialBaseUrl == null &&
          savedUrl != null &&
          savedUrl.trim().isNotEmpty) {
        _baseUrl = savedUrl.trim();
      }
      if (widget.initialApiKey == null &&
          savedKey != null &&
          savedKey.trim().isNotEmpty) {
        _apiKey = savedKey.trim();
      }
    });

    if (widget.enableVoicePlugins) {
      await _initVoice();
    }
    await _fetchTasks();
  }

  Future<void> _openSettingsDialog() async {
    final urlController = TextEditingController(text: _baseUrl);
    final keyController = TextEditingController(text: _apiKey);
    final saved = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Server Settings'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TextField(
              controller: urlController,
              decoration: const InputDecoration(
                labelText: 'Backend API URL',
                hintText: 'https://your-server/api/v1',
                helperText: 'Emulator: http://10.0.2.2:8000/api/v1 | Release: HTTPS',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: keyController,
              obscureText: true,
              decoration: const InputDecoration(
                labelText: 'API Key (X-NEXUS-KEY)',
                helperText: 'Stored in platform secure keystore',
                border: OutlineInputBorder(),
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Save'),
          ),
        ],
      ),
    );

    if (saved == true && urlController.text.trim().isNotEmpty) {
      final newUrl = urlController.text.trim();
      final newKey = keyController.text.trim();
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString('nexus_api_url', newUrl);
      await prefs.remove(_secureKeyName);
      await _writeStoredApiKey(newKey);
      if (!mounted) return;
      setState(() {
        _baseUrl = newUrl;
        _apiKey = newKey;
        _error = _isCleartextRemoteUrl(newUrl)
            ? 'Warning: avoid sending X-NEXUS-KEY over unencrypted remote HTTP. Use HTTPS.'
            : null;
      });
      await _fetchTasks();
    }
  }

  Future<void> _initVoice() async {
    try {
      final available = await _speech.initialize(
        onStatus: (status) {
          if (status == 'done' || status == 'notListening') {
            if (mounted) setState(() => _isListening = false);
          }
        },
        onError: (err) {
          if (mounted) {
            setState(() {
              _isListening = false;
              _error = 'Voice error: ${err.errorMsg}';
            });
          }
        },
      );
      if (mounted) setState(() => _speechReady = available);
    } catch (_) {}
  }

  Future<void> _toggleListening() async {
    if (!_speechReady) {
      setState(() => _error = 'Microphone/Speech recognition not available.');
      return;
    }

    if (_isListening) {
      await _speech.stop();
      setState(() => _isListening = false);
      return;
    }

    setState(() {
      _error = null;
      _isListening = true;
    });

    await _speech.listen(
      listenOptions: SpeechListenOptions(localeId: _localeId),
      onResult: (result) {
        setState(() {
          _controller.text = result.recognizedWords;
        });
      },
    );
  }

  Future<void> _speak(String text) async {
    if (!widget.enableVoicePlugins || !_voiceReplyEnabled || text.trim().isEmpty) {
      return;
    }
    try {
      await _tts.setLanguage(_localeId == 'bn_BD' ? 'bn-BD' : 'en-US');
      await _tts.speak(text);
    } catch (_) {}
  }

  Future<void> _fetchTasks() async {
    try {
      final res = await _client.get(Uri.parse('$_baseUrl/tasks'), headers: _headers());
      if (!mounted) return;
      if (res.statusCode == 200) {
        setState(() {
          _tasks = jsonDecode(res.body) as List<dynamic>;
          if (_error != null && !_error!.startsWith('Warning:')) {
            _error = null;
          }
        });
      } else if (res.statusCode == 401 || res.statusCode == 503) {
        setState(() => _error = 'Unauthorized: check your API Key in Settings.');
      }
    } catch (_) {
      if (!mounted) return;
      setState(() => _error = 'Cannot reach backend at $_baseUrl');
    }
  }

  Future<void> _submitAndPlan() async {
    final text = _controller.text.trim();
    if (text.isEmpty) return;

    final wasListening = _isListening;
    if (_isListening) {
      await _speech.stop();
      setState(() => _isListening = false);
    }

    setState(() {
      _loading = true;
      _error = null;
    });

    try {
      final createRes = await _client.post(
        Uri.parse('$_baseUrl/tasks'),
        headers: _headers(json: true),
        body: jsonEncode({
          'instruction': text,
          'input_mode': wasListening ? 'voice' : 'text',
          'language': _localeId,
          'execution_mode': 'supervised',
          if (_activeConversationId != null)
            'conversation_id': _activeConversationId,
        }),
      );
      if (createRes.statusCode != 202) {
        throw Exception('Create failed: ${createRes.body}');
      }
      final created = jsonDecode(createRes.body) as Map<String, dynamic>;
      final taskId = created['task_id'] as String;

      final planRes = await _client.post(
        Uri.parse('$_baseUrl/tasks/$taskId/plan'),
        headers: _headers(),
      );
      if (planRes.statusCode != 200) {
        throw Exception('Plan failed: ${planRes.body}');
      }
      final planned = jsonDecode(planRes.body) as Map<String, dynamic>;

      _controller.clear();
      await _selectTask(planned);
      await _fetchTasks();

      if (planned['status'] == 'completed') {
        final reply = _extractReply();
        await _speak(reply ?? 'Task completed automatically.');
      } else if (planned['status'] == 'awaiting_clarification') {
        final q = _extractClarificationQuestion();
        await _speak(q ?? 'Clarification needed.');
      } else {
        await _speak('Plan ready for approval.');
      }
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _submitClarification() async {
    if (_selectedTask == null) return;
    final answer = _clarifyController.text.trim();
    if (answer.isEmpty) return;

    final taskId = _selectedTask!['task_id'] as String;
    setState(() {
      _loading = true;
      _error = null;
    });

    try {
      final res = await _client.post(
        Uri.parse('$_baseUrl/tasks/$taskId/clarify'),
        headers: _headers(json: true),
        body: jsonEncode({'answer': answer}),
      );
      if (res.statusCode != 200) {
        throw Exception('Clarification failed: ${res.body}');
      }
      final updated = jsonDecode(res.body) as Map<String, dynamic>;
      _clarifyController.clear();
      await _selectTask(updated);
      await _fetchTasks();
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _selectTask(Map<String, dynamic> task) async {
    final taskId = task['task_id'] as String;
    setState(() {
      _selectedTask = task;
      _selectedSteps = [];
      _selectedEvents = [];
    });

    try {
      final responses = await Future.wait([
        _client.get(Uri.parse('$_baseUrl/tasks/$taskId/steps'), headers: _headers()),
        _client.get(Uri.parse('$_baseUrl/tasks/$taskId/events'), headers: _headers()),
      ]);

      if (!mounted) return;
      setState(() {
        if (responses[0].statusCode == 200) {
          _selectedSteps = jsonDecode(responses[0].body) as List<dynamic>;
        }
        if (responses[1].statusCode == 200) {
          _selectedEvents = jsonDecode(responses[1].body) as List<dynamic>;
        }
      });
    } catch (_) {}
  }

  String? _resolveApprovalHash() {
    final direct = _selectedTask?['approval_hash'];
    if (direct is String && direct.isNotEmpty) return direct;
    for (final e in _selectedEvents.reversed) {
      if (e['event_type'] == 'task.planned') {
        final details = e['details'] as Map<String, dynamic>? ?? {};
        final hash = details['approval_hash'];
        if (hash is String && hash.isNotEmpty) return hash;
      }
    }
    return null;
  }

  String _formatStepPayload(Map<String, dynamic> step) {
    final args = step['arguments'];
    if (args is! Map || args.isEmpty) return '';
    final parts = <String>[];
    if (args['phone_number'] != null) parts.add('Recipient: ${args['phone_number']}');
    if (args['message'] != null && args['message'].toString().isNotEmpty) {
      parts.add('Message: "${args['message']}"');
    }
    if (args['url'] != null) parts.add('URL: ${args['url']}');
    if (args['path'] != null) parts.add('Path: ${args['path']}');
    if (args['title'] != null) parts.add('Title: ${args['title']}');
    return parts.join('\n');
  }

  Future<bool> _confirmHighRiskActions() async {
    final highRiskSteps = _selectedSteps.where((s) {
      final toolId = s['tool_id']?.toString() ?? '';
      final risk = s['risk_level']?.toString() ?? '';
      return risk == 'high' || toolId == 'device.call' || toolId == 'device.sms';
    }).toList();

    if (highRiskSteps.isEmpty) return true;

    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Confirm Device Action'),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'Review the exact action details below before proceeding:',
                style: TextStyle(fontWeight: FontWeight.bold),
              ),
              const SizedBox(height: 10),
              ...highRiskSteps.map((s) {
                final map = s as Map<String, dynamic>;
                final details = _formatStepPayload(map);
                return Padding(
                  padding: const EdgeInsets.only(bottom: 10),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text('Action: ${map['tool_id']}'),
                      if (details.isNotEmpty) Text(details),
                    ],
                  ),
                );
              }),
              const Text(
                'Note: NEXUS will open your phone dialer or SMS composer. You must tap Call/Send yourself.',
                style: TextStyle(fontSize: 12, color: Colors.white70),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('Confirm Action'),
          ),
        ],
      ),
    );
    return confirmed == true;
  }

  Future<void> _decide(String action) async {
    if (_selectedTask == null) return;
    if (action == 'approve') {
      final ok = await _confirmHighRiskActions();
      if (!ok) return;
    }

    final taskId = _selectedTask!['task_id'] as String;
    final approvalHash = _resolveApprovalHash();

    setState(() {
      _loading = true;
      _error = null;
    });

    try {
      final res = action == 'approve'
          ? await _client.post(
              Uri.parse('$_baseUrl/tasks/$taskId/approve'),
              headers: _headers(json: true),
              body: jsonEncode({
                'approval_hash': ?approvalHash,
              }),
            )
          : await _client.post(
              Uri.parse('$_baseUrl/tasks/$taskId/$action'),
              headers: _headers(),
            );

      if (res.statusCode != 200) {
        throw Exception('$action failed: ${res.body}');
      }
      final updated = jsonDecode(res.body) as Map<String, dynamic>;
      await _selectTask(updated);
      await _fetchTasks();

      if (action == 'approve') {
        final outputs = _extractOutputs();
        String? clientNotice;
        for (final o in outputs) {
          final clientAction = o['data']['client_action'];
          if (clientAction is Map && clientAction['uri'] != null) {
            final uri = Uri.parse(clientAction['uri'].toString());
            await _launchExternal(uri);
            final deliveryStatus = clientAction['delivery_status']?.toString();
            if (deliveryStatus == 'dialer_opened') {
              clientNotice = 'Opened phone dialer. Please place the call on your device.';
            } else if (deliveryStatus == 'composer_opened') {
              clientNotice = 'Opened SMS composer. Review and tap Send on your device.';
            }
          }
        }
        final reply = clientNotice ?? _extractReply() ?? 'Task completed and verified.';
        await _speak(reply);
      } else {
        await _speak('Task rejected.');
      }
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _openVisionSheet() async {
    final source = await showModalBottomSheet<ImageSource>(
      context: context,
      builder: (ctx) => SafeArea(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            ListTile(
              leading: const Icon(Icons.camera_alt),
              title: const Text('Take Photo'),
              onTap: () => Navigator.pop(ctx, ImageSource.camera),
            ),
            ListTile(
              leading: const Icon(Icons.photo_library),
              title: const Text('Choose from Gallery'),
              onTap: () => Navigator.pop(ctx, ImageSource.gallery),
            ),
          ],
        ),
      ),
    );
    if (source != null) {
      await _analyzeImage(source);
    }
  }

  Future<void> _analyzeImage(ImageSource source) async {
    final picked = await _picker.pickImage(
      source: source,
      maxWidth: 1280,
      imageQuality: 80,
    );
    if (picked == null) return;

    setState(() {
      _loading = true;
      _error = null;
    });

    try {
      final bytes = await picked.readAsBytes();
      final mime = picked.name.toLowerCase().endsWith('.png')
          ? 'image/png'
          : 'image/jpeg';
      final userPrompt = _controller.text.trim();
      final res = await _client.post(
        Uri.parse('$_baseUrl/vision/analyze'),
        headers: _headers(json: true),
        body: jsonEncode({
          'image_base64': base64Encode(bytes),
          'mime_type': mime,
          'prompt': userPrompt.isNotEmpty
              ? userPrompt
              : 'Describe what you see clearly and extract any important text or action items.',
          'language': _localeId,
        }),
      );

      if (res.statusCode != 200) {
        throw Exception('Vision failed: ${res.body}');
      }

      final data = jsonDecode(res.body) as Map<String, dynamic>;
      final analysis = (data['analysis'] ?? '').toString();

      if (_voiceReplyEnabled && analysis.isNotEmpty) {
        await _speak(analysis);
      }
      if (!mounted) return;

      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('NEXUS Vision'),
          content: SingleChildScrollView(child: SelectableText(analysis)),
          actions: [
            TextButton(
              onPressed: () {
                _controller.text = analysis;
                Navigator.pop(ctx);
              },
              child: const Text('Use as Input'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('Close'),
            ),
          ],
        ),
      );
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Color _statusColor(String status) {
    switch (status) {
      case 'completed':
        return Colors.greenAccent;
      case 'awaiting_approval':
      case 'awaiting_clarification':
        return Colors.amberAccent;
      case 'failed':
      case 'cancelled':
        return Colors.redAccent;
      default:
        return Colors.cyanAccent;
    }
  }

  String? _extractClarificationQuestion() {
    final direct = _selectedTask?['clarification_question'];
    if (direct is String && direct.trim().isNotEmpty) return direct.trim();
    for (final e in _selectedEvents.reversed) {
      if (e['event_type'] == 'task.clarification_requested') {
        final details = e['details'] as Map<String, dynamic>? ?? {};
        final q = details['question'];
        if (q is String && q.trim().isNotEmpty) return q.trim();
      }
    }
    return null;
  }

  String? _extractReply() {
    for (final e in _selectedEvents.reversed) {
      final details = e['details'] as Map<String, dynamic>? ?? {};
      final reply = details['reply'];
      if (reply is String && reply.trim().isNotEmpty) {
        return reply.trim();
      }
    }
    return null;
  }

  List<dynamic> _extractOutputs() {
    final outputs = [];
    for (final e in _selectedEvents) {
      if (e['event_type'] == 'step.executed') {
        final details = e['details'] as Map<String, dynamic>? ?? {};
        final output = details['output'];
        if (output is Map<String, dynamic> && output.isNotEmpty) {
          outputs.add({
            'tool_id': details['tool_id'] ?? 'tool',
            'data': output,
          });
        }
      }
    }
    return outputs;
  }

  @override
  Widget build(BuildContext context) {
    Widget activeBody;
    switch (_selectedTabIndex) {
      case 1:
        activeBody = ConversationsScreen(
          api: _api,
          activeConversationId: _activeConversationId,
          onSelectActive: (id, title) {
            setState(() {
              _activeConversationId = id;
              _activeConversationTitle = title;
            });
          },
        );
        break;
      case 2:
        activeBody = MemoryScreen(api: _api);
        break;
      case 3:
        activeBody = ContactsScreen(api: _api);
        break;
      case 4:
        activeBody = SettingsScreen(
          api: _api,
          baseUrl: _baseUrl,
          apiKey: _apiKey,
          onSaveCredentials: _saveCredentialsFromSettings,
          onResetCredentials: _resetCredentialsFromSettings,
        );
        break;
      default:
        activeBody = _buildAssistantTab(context);
    }

    return Scaffold(
      body: activeBody,
      bottomNavigationBar: NavigationBar(
        selectedIndex: _selectedTabIndex,
        onDestinationSelected: (idx) => setState(() => _selectedTabIndex = idx),
        destinations: const [
          NavigationDestination(
            icon: Icon(Icons.assistant_outlined),
            selectedIcon: Icon(Icons.assistant),
            label: 'Assistant',
          ),
          NavigationDestination(
            icon: Icon(Icons.chat_bubble_outline),
            selectedIcon: Icon(Icons.chat_bubble),
            label: 'Chats',
          ),
          NavigationDestination(
            icon: Icon(Icons.psychology_outlined),
            selectedIcon: Icon(Icons.psychology),
            label: 'Memory',
          ),
          NavigationDestination(
            icon: Icon(Icons.contacts_outlined),
            selectedIcon: Icon(Icons.contacts),
            label: 'Contacts',
          ),
          NavigationDestination(
            icon: Icon(Icons.tune_outlined),
            selectedIcon: Icon(Icons.tune),
            label: 'Settings',
          ),
        ],
      ),
    );
  }

  Widget _buildAssistantTab(BuildContext context) {
    final status = _selectedTask?['status']?.toString() ?? '';
    final outputs = _extractOutputs();
    final reply = _extractReply();
    final clarificationQuestion = _extractClarificationQuestion();

    return Scaffold(
      appBar: AppBar(
        title: const Text('NEXUS AI'),
        actions: [
          TextButton(
            onPressed: () {
              setState(() {
                _localeId = _localeId == 'en_US' ? 'bn_BD' : 'en_US';
              });
            },
            child: Text(_localeId == 'en_US' ? 'EN' : 'BN'),
          ),
          IconButton(
            tooltip: _voiceReplyEnabled ? 'Mute voice replies' : 'Enable voice replies',
            icon: Icon(_voiceReplyEnabled ? Icons.volume_up : Icons.volume_off),
            onPressed: () => setState(() => _voiceReplyEnabled = !_voiceReplyEnabled),
          ),
          IconButton(
            tooltip: 'Vision (Camera / Photo)',
            icon: const Icon(Icons.camera_alt_outlined),
            onPressed: _loading ? null : _openVisionSheet,
          ),
          IconButton(
            tooltip: 'Server Settings',
            icon: const Icon(Icons.settings),
            onPressed: _openSettingsDialog,
          ),
          IconButton(
            icon: const Icon(Icons.refresh),
            onPressed: _fetchTasks,
          ),
        ],
      ),
      body: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          children: [
            if (_activeConversationId != null)
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Align(
                  alignment: Alignment.centerLeft,
                  child: InputChip(
                    avatar: const Icon(Icons.chat_bubble, size: 16),
                    label: Text('Chat: ${_activeConversationTitle ?? "Active"}'),
                    onDeleted: () => setState(() {
                      _activeConversationId = null;
                      _activeConversationTitle = null;
                    }),
                  ),
                ),
              ),
            Row(
              children: [
                IconButton.filledTonal(
                  onPressed: _loading ? null : _toggleListening,
                  icon: Icon(
                    _isListening ? Icons.mic : Icons.mic_none,
                    color: _isListening ? Colors.redAccent : null,
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: TextField(
                    controller: _controller,
                    enabled: !_loading,
                    onSubmitted: (_) => _submitAndPlan(),
                    decoration: InputDecoration(
                      hintText: _isListening
                          ? 'Listening (${_localeId == 'en_US' ? 'EN' : 'BN'})...'
                          : 'Speak or type...',
                      border: const OutlineInputBorder(),
                    ),
                  ),
                ),
                const SizedBox(width: 10),
                FilledButton.icon(
                  onPressed: _loading ? null : _submitAndPlan,
                  icon: _loading
                      ? const SizedBox(
                          width: 16,
                          height: 16,
                          child: CircularProgressIndicator(strokeWidth: 2),
                        )
                      : const Icon(Icons.send),
                  label: const Text('Plan'),
                ),
              ],
            ),
            if (_error != null) ...[
              const SizedBox(height: 12),
              Text(_error!, style: const TextStyle(color: Colors.redAccent)),
            ],
            const SizedBox(height: 16),

            if (_selectedTask != null)
              ConstrainedBox(
                constraints: const BoxConstraints(maxHeight: 290),
                child: Card(
                  child: SingleChildScrollView(
                    padding: const EdgeInsets.all(16),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Expanded(
                              child: Text(
                                _selectedTask!['objective'] ?? 'No objective yet',
                                style: Theme.of(context).textTheme.titleMedium,
                              ),
                            ),
                            Chip(
                              label: Text(status.toUpperCase()),
                              side: BorderSide(color: _statusColor(status)),
                            ),
                          ],
                        ),
                        if (reply != null) ...[
                          const SizedBox(height: 10),
                          Container(
                            width: double.infinity,
                            padding: const EdgeInsets.all(12),
                            decoration: BoxDecoration(
                              color: Colors.cyanAccent.withValues(alpha: 0.12),
                              borderRadius: BorderRadius.circular(10),
                              border: Border.all(
                                color: Colors.cyanAccent.withValues(alpha: 0.4),
                              ),
                            ),
                            child: Text(reply, style: const TextStyle(fontSize: 14)),
                          ),
                        ],
                        if (status == 'awaiting_clarification' &&
                            clarificationQuestion != null) ...[
                          const SizedBox(height: 10),
                          Text(
                            clarificationQuestion,
                            style: const TextStyle(
                              color: Colors.amberAccent,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                          const SizedBox(height: 8),
                          Row(
                            children: [
                              Expanded(
                                child: TextField(
                                  controller: _clarifyController,
                                  enabled: !_loading,
                                  decoration: const InputDecoration(
                                    hintText: 'Provide clarification...',
                                    border: OutlineInputBorder(),
                                    isDense: true,
                                  ),
                                ),
                              ),
                              const SizedBox(width: 8),
                              FilledButton(
                                onPressed: _loading ? null : _submitClarification,
                                child: const Text('Reply'),
                              ),
                            ],
                          ),
                        ],
                        const SizedBox(height: 8),
                        ..._selectedSteps.map((s) {
                          final map = s as Map<String, dynamic>;
                          final payloadText = _formatStepPayload(map);
                          return ListTile(
                            dense: true,
                            contentPadding: EdgeInsets.zero,
                            leading: const Icon(Icons.build_circle_outlined),
                            title: Text('${map['tool_id']} — ${map['description']}'),
                            subtitle: Text(
                              'Risk: ${map['risk_level']} | Status: ${map['status']} | Verified: ${map['verification_status'] ?? 'pending'}'
                              '${payloadText.isNotEmpty ? '\n$payloadText' : ''}',
                            ),
                          );
                        }),
                        if (outputs.isNotEmpty) ...[
                          const Divider(),
                          const Text('Tool Output', style: TextStyle(fontWeight: FontWeight.bold)),
                          const SizedBox(height: 6),
                          ...outputs.map(
                            (o) => Container(
                              width: double.infinity,
                              margin: const EdgeInsets.only(bottom: 8),
                              padding: const EdgeInsets.all(10),
                              decoration: BoxDecoration(
                                color: Colors.black38,
                                borderRadius: BorderRadius.circular(8),
                                border: Border.all(color: Colors.white12),
                              ),
                              child: SelectableText(
                                const JsonEncoder.withIndent('  ').convert(o['data']),
                                style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                              ),
                            ),
                          ),
                        ],
                        if (_selectedEvents.isNotEmpty) ...[
                          const Divider(),
                          const Text('Audit Timeline', style: TextStyle(fontWeight: FontWeight.bold)),
                          const SizedBox(height: 4),
                          ..._selectedEvents.map(
                            (e) => Padding(
                              padding: const EdgeInsets.symmetric(vertical: 2),
                              child: Text(
                                '• ${e['event_type']} (${e['actor']}) — ${e['created_at']}',
                                style: const TextStyle(fontSize: 12, color: Colors.white70),
                              ),
                            ),
                          ),
                        ],
                        if (status == 'awaiting_approval') ...[
                          const SizedBox(height: 12),
                          Row(
                            mainAxisAlignment: MainAxisAlignment.end,
                            children: [
                              OutlinedButton.icon(
                                onPressed: _loading ? null : () => _decide('reject'),
                                icon: const Icon(Icons.close, color: Colors.redAccent),
                                label: const Text('Reject'),
                              ),
                              const SizedBox(width: 12),
                              FilledButton.icon(
                                onPressed: _loading ? null : () => _decide('approve'),
                                icon: const Icon(Icons.check),
                                label: const Text('Approve & Execute'),
                              ),
                            ],
                          ),
                        ],
                      ],
                    ),
                  ),
                ),
              ),

            const SizedBox(height: 16),
            const Align(
              alignment: Alignment.centerLeft,
              child: Text('Recent Tasks', style: TextStyle(fontWeight: FontWeight.bold)),
            ),
            const SizedBox(height: 8),

            Expanded(
              child: ListView.builder(
                itemCount: _tasks.length,
                itemBuilder: (context, i) {
                  final t = _tasks[i] as Map<String, dynamic>;
                  final st = t['status'].toString();
                  return ListTile(
                    title: Text(t['objective'] ?? t['task_id']),
                    subtitle: Text(t['task_id']),
                    trailing: Text(
                      st,
                      style: TextStyle(color: _statusColor(st), fontWeight: FontWeight.bold),
                    ),
                    onTap: () => _selectTask(t),
                  );
                },
              ),
            ),
          ],
        ),
      ),
    );
  }
}


class VerificationBadge extends StatelessWidget {
  final String status;

  const VerificationBadge({super.key, required this.status});

  @override
  Widget build(BuildContext context) {
    final normalized = status.toLowerCase();
    late final String label;
    late final Color color;

    switch (normalized) {
      case 'verified_completed':
      case 'verified':
        label = 'Verified';
        color = Colors.green;
        break;
      case 'submitted':
        label = 'Submitted';
        color = Colors.blue;
        break;
      case 'partially_completed':
        label = 'Partial';
        color = Colors.orange;
        break;
      case 'awaiting_approval':
        label = 'Needs Approval';
        color = Colors.deepOrange;
        break;
      case 'awaiting_clarification':
        label = 'Needs Clarification';
        color = Colors.amber;
        break;
      case 'failed':
        label = 'Failed';
        color = Colors.red;
        break;
      default:
        label = 'Unknown';
        color = Colors.grey;
        break;
    }

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.14),
        borderRadius: BorderRadius.circular(12),
        border: Border.all(color: color.withValues(alpha: 0.6)),
      ),
      child: Text(
        label,
        style: TextStyle(
          color: color,
          fontSize: 12,
          fontWeight: FontWeight.w600,
        ),
      ),
    );
  }
}
