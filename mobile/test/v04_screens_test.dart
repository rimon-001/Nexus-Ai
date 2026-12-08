import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'package:mobile/main.dart';

void main() {
  setUp(() {
    SharedPreferences.setMockInitialValues({});
  });

  testWidgets('v0.4 NavigationBar switches across Chats, Memory, Contacts, and Settings',
      (WidgetTester tester) async {
    final mockClient = MockClient((request) async {
      final path = request.url.path;

      if (request.method == 'GET' && path.endsWith('/tasks')) {
        return http.Response(jsonEncode([]), 200);
      }
      if (request.method == 'GET' && path.endsWith('/conversations')) {
        return http.Response(
          jsonEncode([
            {
              'conversation_id': '11111111-1111-1111-1111-111111111111',
              'title': 'Sprint Planning',
              'created_at': '2026-12-08T00:00:00Z',
              'updated_at': '2026-12-08T00:00:00Z',
              'message_count': 3,
            }
          ]),
          200,
        );
      }
      if (request.method == 'GET' && path.endsWith('/memory')) {
        return http.Response(
          jsonEncode([
            {
              'memory_id': '22222222-2222-2222-2222-222222222222',
              'title': 'Editor Choice',
              'content': 'Uses VS Code on MacBook Air',
              'category': 'preference',
              'sensitivity': 'normal',
              'tags': ['dev'],
              'source': 'user_api',
              'created_at': '2026-12-08T00:00:00Z',
              'updated_at': '2026-12-08T00:00:00Z',
              'expires_at': null,
            }
          ]),
          200,
        );
      }
      if (request.method == 'GET' && path.endsWith('/contacts')) {
        return http.Response(
          jsonEncode([
            {
              'contact_id': '33333333-3333-3333-3333-333333333333',
              'alias': 'Rafi',
              'display_name': 'Rafi Ahmed',
              'phone_number': '+8801722222222',
              'relationship_label': 'friend',
              'notes': null,
              'created_at': '2026-12-08T00:00:00Z',
            },
            {
              'contact_id': '44444444-4444-4444-4444-444444444444',
              'alias': 'Rafi',
              'display_name': 'Rafi Khan',
              'phone_number': '+8801733333333',
              'relationship_label': 'classmate',
              'notes': null,
              'created_at': '2026-12-08T00:00:00Z',
            },
          ]),
          200,
        );
      }
      if (request.method == 'GET' && path.endsWith('/ready')) {
        return http.Response(
          jsonEncode({'status': 'ready', 'schema_revision': '0005_contact_aliases'}),
          200,
        );
      }
      return http.Response('{}', 404);
    });

    await tester.pumpWidget(
      NexusApp(
        httpClient: mockClient,
        enableVoicePlugins: false,
        initialBaseUrl: 'http://127.0.0.1:8000/api/v1',
        initialApiKey: 'test-secret-key',
        apiKeyReader: () async => 'test-secret-key',
        apiKeyWriter: (_) async {},
        urlLauncher: (_) async => true,
      ),
    );
    await tester.pumpAndSettle();

    await tester.tap(find.text('Chats'));
    await tester.pumpAndSettle();
    expect(find.text('Conversations'), findsOneWidget);
    expect(find.text('Sprint Planning'), findsOneWidget);

    await tester.tap(find.text('Memory'));
    await tester.pumpAndSettle();
    expect(find.text('Editor Choice'), findsOneWidget);
    expect(find.textContaining('PRIVATE memories are excluded'), findsOneWidget);

    await tester.tap(find.text('Contacts'));
    await tester.pumpAndSettle();
    expect(find.text('Rafi Ahmed'), findsOneWidget);
    expect(find.text('Rafi Khan'), findsOneWidget);
    expect(find.textContaining('Ambiguous alias'), findsNWidgets(2));

    await tester.tap(find.text('Settings'));
    await tester.pumpAndSettle();
    expect(find.text('Settings & Security'), findsOneWidget);
    await tester.tap(find.text('Test Connection'));
    await tester.pumpAndSettle();
    expect(find.textContaining('0005_contact_aliases'), findsOneWidget);
  });
}
