import 'dart:async';
import 'dart:convert';
import 'package:http/http.dart' as http;

class NexusApiException implements Exception {
  final int? statusCode;
  final String message;

  const NexusApiException(this.message, {this.statusCode});

  @override
  String toString() => message;
}

class NexusApiClient {
  final http.Client client;
  final String Function() baseUrlProvider;
  final String Function() apiKeyProvider;
  final Duration timeout;

  NexusApiClient({
    required this.client,
    required this.baseUrlProvider,
    required this.apiKeyProvider,
    this.timeout = const Duration(seconds: 15),
  });

  String get baseUrl => baseUrlProvider().trim().replaceAll(RegExp(r'/+$'), '');

  Map<String, String> _headers({bool jsonBody = false}) {
    final headers = <String, String>{};
    final key = apiKeyProvider().trim();
    if (key.isNotEmpty) {
      headers['X-NEXUS-KEY'] = key;
    }
    if (jsonBody) {
      headers['Content-Type'] = 'application/json';
    }
    return headers;
  }

  Uri _uri(String path, [Map<String, String>? query]) {
    final normalizedPath = path.startsWith('/') ? path : '/$path';
    final uri = Uri.parse('$baseUrl$normalizedPath');
    if (query == null || query.isEmpty) return uri;
    return uri.replace(queryParameters: query);
  }

  Future<dynamic> _send(Future<http.Response> Function() call) async {
    try {
      final resp = await call().timeout(timeout);
      if (resp.statusCode == 204) return null;
      final dynamic decoded = resp.body.isEmpty ? null : jsonDecode(resp.body);
      if (resp.statusCode >= 200 && resp.statusCode < 300) {
        return decoded;
      }
      throw NexusApiException(
        _friendlyError(resp.statusCode, decoded),
        statusCode: resp.statusCode,
      );
    } on NexusApiException {
      rethrow;
    } on TimeoutException {
      throw const NexusApiException('Request timed out. Check backend connection.');
    } catch (_) {
      throw NexusApiException('Cannot reach backend at $baseUrl');
    }
  }

  String _friendlyError(int statusCode, dynamic body) {
    if (statusCode == 401) {
      return 'Authentication failed. Check your NEXUS API key in Settings.';
    }
    if (statusCode == 503) {
      return 'Backend unavailable or database not ready.';
    }
    if (body is Map<String, dynamic>) {
      final detail = body['detail'];
      if (detail is Map<String, dynamic> && detail['message'] is String) {
        return detail['message'] as String;
      }
      if (detail is String && detail.isNotEmpty) {
        return detail;
      }
    }
    return 'Request failed (HTTP $statusCode).';
  }

  Future<Map<String, dynamic>> checkReadiness() async {
    final data = await _send(() => client.get(_uri('/ready'), headers: _headers()));
    return (data as Map).cast<String, dynamic>();
  }

  Future<List<Map<String, dynamic>>> listConversations({
    int limit = 30,
    int offset = 0,
  }) async {
    final data = await _send(
      () => client.get(
        _uri('/conversations', {'limit': '$limit', 'offset': '$offset'}),
        headers: _headers(),
      ),
    );
    return (data as List).map((e) => (e as Map).cast<String, dynamic>()).toList();
  }

  Future<Map<String, dynamic>> createConversation({String? title}) async {
    final payload = <String, dynamic>{};
    if (title != null && title.trim().isNotEmpty) {
      payload['title'] = title.trim();
    }
    final data = await _send(
      () => client.post(
        _uri('/conversations'),
        headers: _headers(jsonBody: true),
        body: jsonEncode(payload),
      ),
    );
    return (data as Map).cast<String, dynamic>();
  }

  Future<Map<String, dynamic>> renameConversation(String id, String title) async {
    final data = await _send(
      () => client.patch(
        _uri('/conversations/$id'),
        headers: _headers(jsonBody: true),
        body: jsonEncode({'title': title.trim()}),
      ),
    );
    return (data as Map).cast<String, dynamic>();
  }

  Future<void> deleteConversation(String id) async {
    await _send(() => client.delete(_uri('/conversations/$id'), headers: _headers()));
  }

  Future<List<Map<String, dynamic>>> listMessages(
    String conversationId, {
    int limit = 50,
    int offset = 0,
  }) async {
    final data = await _send(
      () => client.get(
        _uri('/conversations/$conversationId/messages', {
          'limit': '$limit',
          'offset': '$offset',
        }),
        headers: _headers(),
      ),
    );
    return (data as List).map((e) => (e as Map).cast<String, dynamic>()).toList();
  }

  Future<Map<String, dynamic>> postMessage(String conversationId, String content) async {
    final data = await _send(
      () => client.post(
        _uri('/conversations/$conversationId/messages'),
        headers: _headers(jsonBody: true),
        body: jsonEncode({'content': content.trim()}),
      ),
    );
    return (data as Map).cast<String, dynamic>();
  }

  Future<List<Map<String, dynamic>>> listMemories({
    String? category,
    String? query,
    int limit = 50,
    int offset = 0,
  }) async {
    final params = <String, String>{'limit': '$limit', 'offset': '$offset'};
    if (category != null && category.isNotEmpty) params['category'] = category;
    if (query != null && query.trim().isNotEmpty) params['q'] = query.trim();
    final data = await _send(
      () => client.get(_uri('/memory', params), headers: _headers()),
    );
    return (data as List).map((e) => (e as Map).cast<String, dynamic>()).toList();
  }

  Future<Map<String, dynamic>> createMemory({
    required String title,
    required String content,
    required String category,
    required String sensitivity,
    List<String> tags = const [],
  }) async {
    final data = await _send(
      () => client.post(
        _uri('/memory'),
        headers: _headers(jsonBody: true),
        body: jsonEncode({
          'title': title.trim(),
          'content': content.trim(),
          'category': category,
          'sensitivity': sensitivity,
          'tags': tags,
        }),
      ),
    );
    return (data as Map).cast<String, dynamic>();
  }

  Future<Map<String, dynamic>> updateMemory(
    String id, {
    String? title,
    String? content,
    String? category,
    String? sensitivity,
    List<String>? tags,
  }) async {
    final payload = <String, dynamic>{};
    if (title != null) payload['title'] = title.trim();
    if (content != null) payload['content'] = content.trim();
    if (category != null) payload['category'] = category;
    if (sensitivity != null) payload['sensitivity'] = sensitivity;
    if (tags != null) payload['tags'] = tags;
    final data = await _send(
      () => client.patch(
        _uri('/memory/$id'),
        headers: _headers(jsonBody: true),
        body: jsonEncode(payload),
      ),
    );
    return (data as Map).cast<String, dynamic>();
  }

  Future<void> deleteMemory(String id) async {
    await _send(() => client.delete(_uri('/memory/$id'), headers: _headers()));
  }

  Future<List<Map<String, dynamic>>> listContacts({String? query}) async {
    final params = <String, String>{};
    if (query != null && query.trim().isNotEmpty) params['q'] = query.trim();
    final data = await _send(
      () => client.get(_uri('/contacts', params), headers: _headers()),
    );
    return (data as List).map((e) => (e as Map).cast<String, dynamic>()).toList();
  }

  Future<Map<String, dynamic>> createContact({
    required String alias,
    required String displayName,
    required String phoneNumber,
    String? relationshipLabel,
    String? notes,
  }) async {
    final data = await _send(
      () => client.post(
        _uri('/contacts'),
        headers: _headers(jsonBody: true),
        body: jsonEncode({
          'alias': alias.trim(),
          'display_name': displayName.trim(),
          'phone_number': phoneNumber.trim(),
          'relationship_label':
              relationshipLabel != null && relationshipLabel.trim().isNotEmpty
                  ? relationshipLabel.trim()
                  : null,
          'notes': notes != null && notes.trim().isNotEmpty ? notes.trim() : null,
        }),
      ),
    );
    return (data as Map).cast<String, dynamic>();
  }

  Future<Map<String, dynamic>> updateContact(
    String id, {
    String? alias,
    String? displayName,
    String? phoneNumber,
    String? relationshipLabel,
    String? notes,
  }) async {
    final payload = <String, dynamic>{};
    if (alias != null) payload['alias'] = alias.trim();
    if (displayName != null) payload['display_name'] = displayName.trim();
    if (phoneNumber != null) payload['phone_number'] = phoneNumber.trim();
    if (relationshipLabel != null) payload['relationship_label'] = relationshipLabel.trim();
    if (notes != null) payload['notes'] = notes.trim();
    final data = await _send(
      () => client.patch(
        _uri('/contacts/$id'),
        headers: _headers(jsonBody: true),
        body: jsonEncode(payload),
      ),
    );
    return (data as Map).cast<String, dynamic>();
  }

  Future<void> deleteContact(String id) async {
    await _send(() => client.delete(_uri('/contacts/$id'), headers: _headers()));
  }

  Future<Map<String, dynamic>> sendAssistantTurn({
    required String message,
    String inputMode = 'text',
    String? language,
    String executionMode = 'supervised',
    String? conversationId,
  }) async {
    final res = await _send(
      () => client.post(
        _uri('/api/v1/assistant/turn'),
        headers: _headers(),
        body: jsonEncode({
          'message': message,
          'input_mode': inputMode,
          'execution_mode': executionMode,
          if (language != null) 'language': language,
          if (conversationId != null) 'conversation_id': conversationId,
        }),
      ),
    );
    return Map<String, dynamic>.from(res as Map);
  }
}
