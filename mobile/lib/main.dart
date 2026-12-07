import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:image_picker/image_picker.dart';
import 'package:flutter_tts/flutter_tts.dart';
import 'package:http/http.dart' as http;
import 'package:shared_preferences/shared_preferences.dart';
import 'package:speech_to_text/speech_to_text.dart';
import 'package:url_launcher/url_launcher.dart';

void main() {
  runApp(const NexusApp());
}

class NexusApp extends StatelessWidget {
  const NexusApp({super.key});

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
      home: const NexusDashboard(),
    );
  }
}

class NexusDashboard extends StatefulWidget {
  const NexusDashboard({super.key});

  @override
  State<NexusDashboard> createState() => _NexusDashboardState();
}

class _NexusDashboardState extends State<NexusDashboard> {
  static const String _defaultApiUrl = String.fromEnvironment(
    'API_URL',
    defaultValue: 'http://127.0.0.1:8000/api/v1',
  );

  String _baseUrl = _defaultApiUrl;
  String _apiKey = const String.fromEnvironment('NEXUS_API_KEY', defaultValue: '');

  Map<String, String> _headers({bool json = false}) => {
        if (json) 'Content-Type': 'application/json',
        if (_apiKey.isNotEmpty) 'X-NEXUS-KEY': _apiKey,
      };
  final TextEditingController _controller = TextEditingController();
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
    _initApp();
  }

  Future<void> _initApp() async {
    final prefs = await SharedPreferences.getInstance();
    final savedUrl = prefs.getString('nexus_api_url');
    final savedKey = prefs.getString('nexus_api_key');
    setState(() {
      if (savedUrl != null && savedUrl.trim().isNotEmpty) _baseUrl = savedUrl.trim();
      if (savedKey != null && savedKey.trim().isNotEmpty) _apiKey = savedKey.trim();
    });
    await _initVoice();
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
                hintText: 'http://192.168.0.140:8000/api/v1',
                border: OutlineInputBorder(),
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: keyController,
              obscureText: true,
              decoration: const InputDecoration(
                labelText: 'API Key (X-NEXUS-KEY)',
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
      final prefs = await SharedPreferences.getInstance();
      await prefs.setString('nexus_api_url', urlController.text.trim());
      await prefs.setString('nexus_api_key', keyController.text.trim());
      setState(() {
        _baseUrl = urlController.text.trim();
        _apiKey = keyController.text.trim();
        _error = null;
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
      localeId: _localeId,
      onResult: (result) {
        setState(() {
          _controller.text = result.recognizedWords;
        });
      },
    );
  }

  Future<void> _speak(String text) async {
    if (!_voiceReplyEnabled || text.trim().isEmpty) return;
    try {
      await _tts.setLanguage(_localeId == 'bn_BD' ? 'bn-BD' : 'en-US');
      await _tts.speak(text);
    } catch (_) {}
  }

  Future<void> _fetchTasks() async {
    try {
      final res = await http.get(Uri.parse('$_baseUrl/tasks'), headers: _headers());
      if (res.statusCode == 200) {
        setState(() {
          _tasks = jsonDecode(res.body) as List<dynamic>;
          _error = null;
        });
      } else if (res.statusCode == 401) {
        setState(() => _error = 'Unauthorized: set your API Key in Settings.');
      }
    } catch (e) {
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
      final createRes = await http.post(
        Uri.parse('$_baseUrl/tasks'),
        headers: _headers(json: true),
        body: jsonEncode({
          'instruction': text,
          'input_mode': wasListening ? 'voice' : 'text',
          'language': _localeId,
          'execution_mode': 'supervised',
        }),
      );
      if (createRes.statusCode != 202) {
        throw Exception('Create failed: ${createRes.body}');
      }
      final created = jsonDecode(createRes.body) as Map<String, dynamic>;
      final taskId = created['task_id'] as String;

      final planRes = await http.post(Uri.parse('$_baseUrl/tasks/$taskId/plan'), headers: _headers());
      if (planRes.statusCode != 200) {
        throw Exception('Plan failed: ${planRes.body}');
      }
      final planned = jsonDecode(planRes.body) as Map<String, dynamic>;

      _controller.clear();
      await _selectTask(planned);
      await _fetchTasks();

      if (planned['status'] == 'completed') {
        final reply = _extractReply();
        if (reply != null) {
          await _speak(reply);
        } else {
          await _speak('Task completed automatically.');
        }
      } else {
        await _speak('Plan ready for approval.');
      }
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      setState(() => _loading = false);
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
        http.get(Uri.parse('$_baseUrl/tasks/$taskId/steps'), headers: _headers()),
        http.get(Uri.parse('$_baseUrl/tasks/$taskId/events'), headers: _headers()),
      ]);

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

  Future<void> _decide(String action) async {
    if (_selectedTask == null) return;
    final taskId = _selectedTask!['task_id'] as String;

    setState(() {
      _loading = true;
      _error = null;
    });

    try {
      final res = await http.post(Uri.parse('$_baseUrl/tasks/$taskId/$action'), headers: _headers());
      if (res.statusCode != 200) {
        throw Exception('$action failed: ${res.body}');
      }
      final updated = jsonDecode(res.body) as Map<String, dynamic>;
      await _selectTask(updated);
      await _fetchTasks();

      if (action == 'approve') {
        final outputs = _extractOutputs();
        for (final o in outputs) {
          final clientAction = o['data']['client_action'];
          if (clientAction is Map && clientAction['uri'] != null) {
            final uri = Uri.parse(clientAction['uri'].toString());
            await launchUrl(uri, mode: LaunchMode.externalApplication);
          }
        }
        final reply = _extractReply();
        if (reply != null) {
          await _speak(reply);
        } else {
          await _speak('Task completed and verified.');
        }
      } else {
        await _speak('Task rejected.');
      }
    } catch (e) {
      setState(() => _error = e.toString());
    } finally {
      setState(() => _loading = false);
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
      final res = await http.post(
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
      setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Color _statusColor(String status) {
    switch (status) {
      case 'completed':
        return Colors.greenAccent;
      case 'awaiting_approval':
        return Colors.amberAccent;
      case 'failed':
      case 'cancelled':
        return Colors.redAccent;
      default:
        return Colors.cyanAccent;
    }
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
    final status = _selectedTask?['status']?.toString() ?? '';
    final outputs = _extractOutputs();
    final reply = _extractReply();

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
                constraints: const BoxConstraints(maxHeight: 340),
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
                              border: Border.all(color: Colors.cyanAccent.withValues(alpha: 0.4)),
                            ),
                            child: Text(reply, style: const TextStyle(fontSize: 14)),
                          ),
                        ],
                        const SizedBox(height: 8),
                        ..._selectedSteps.map(
                          (s) => ListTile(
                            dense: true,
                            contentPadding: EdgeInsets.zero,
                            leading: const Icon(Icons.build_circle_outlined),
                            title: Text('${s['tool_id']} — ${s['description']}'),
                            subtitle: Text(
                              'Risk: ${s['risk_level']} | Status: ${s['status']} | Verified: ${s['verification_status'] ?? 'pending'}',
                            ),
                          ),
                        ),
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
