import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'package:mobile/main.dart';

void main() {
  setUp(() {
    SharedPreferences.setMockInitialValues({});
  });

  testWidgets('NexusApp loads dashboard and sends X-NEXUS-KEY header', (WidgetTester tester) async {
    String? receivedKey;

    final mockClient = MockClient((request) async {
      receivedKey = request.headers['X-NEXUS-KEY'];
      if (request.method == 'GET' && request.url.path.endsWith('/tasks')) {
        return http.Response(jsonEncode([]), 200);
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

    expect(find.text('NEXUS AI'), findsOneWidget);
    expect(find.text('Recent Tasks'), findsOneWidget);
    expect(receivedKey, equals('test-secret-key'));
  });

  testWidgets('Device SMS requires exact recipient/message confirmation and binds approval_hash',
      (WidgetTester tester) async {
    final launchedUris = <Uri>[];
    String? sentApprovalHash;
    int approveCalls = 0;

    const taskId = '11111111-1111-1111-1111-111111111111';
    const approvalHash = 'sha256-test-hash-999';
    String taskStatus = 'awaiting_approval';

    final mockClient = MockClient((request) async {
      final path = request.url.path;

      if (request.method == 'GET' && path.endsWith('/tasks')) {
        return http.Response(jsonEncode([]), 200);
      }
      if (request.method == 'POST' && path.endsWith('/tasks')) {
        return http.Response(
          jsonEncode({
            'task_id': taskId,
            'status': 'received',
            'objective': null,
            'created_at': '2026-12-08T00:00:00Z',
          }),
          202,
        );
      }
      if (request.method == 'POST' && path.endsWith('/tasks/$taskId/plan')) {
        return http.Response(
          jsonEncode({
            'task_id': taskId,
            'status': 'awaiting_approval',
            'objective': 'Draft SMS to +8801700000000',
            'created_at': '2026-12-08T00:00:00Z',
            'approval_hash': approvalHash,
          }),
          200,
        );
      }
      if (request.method == 'GET' && path.endsWith('/tasks/$taskId/steps')) {
        return http.Response(
          jsonEncode([
            {
              'step_id': '22222222-2222-2222-2222-222222222222',
              'step_key': 'step_1',
              'description': 'Open SMS composer',
              'tool_id': 'device.sms',
              'status': taskStatus,
              'risk_level': 'high',
              'verification_status': null,
              'error_code': null,
              'arguments': {
                'phone_number': '+8801700000000',
                'message': 'Hello from NEXUS',
              },
              'depends_on': [],
            }
          ]),
          200,
        );
      }
      if (request.method == 'GET' && path.endsWith('/tasks/$taskId/events')) {
        final events = <Map<String, dynamic>>[
          {
            'event_id': '33333333-3333-3333-3333-333333333333',
            'event_type': 'task.planned',
            'actor': 'planner',
            'details': {'approval_hash': approvalHash},
            'created_at': '2026-12-08T00:00:01Z',
          },
        ];
        if (taskStatus == 'completed') {
          events.add({
            'event_id': '44444444-4444-4444-4444-444444444444',
            'event_type': 'step.executed',
            'actor': 'execution_engine',
            'details': {
              'tool_id': 'device.sms',
              'output': {
                'client_action': {
                  'type': 'sms',
                  'uri': 'sms:+8801700000000?body=Hello%20from%20NEXUS',
                  'recipient': '+8801700000000',
                  'message_preview': 'Hello from NEXUS',
                  'requires_user_send': true,
                  'delivery_status': 'composer_opened',
                },
              },
            },
            'created_at': '2026-12-08T00:00:02Z',
          });
        }
        return http.Response(jsonEncode(events), 200);
      }
      if (request.method == 'POST' && path.endsWith('/tasks/$taskId/approve')) {
        approveCalls += 1;
        final body = jsonDecode(request.body) as Map<String, dynamic>;
        sentApprovalHash = body['approval_hash'] as String?;
        taskStatus = 'completed';
        return http.Response(
          jsonEncode({
            'task_id': taskId,
            'status': 'completed',
            'objective': 'Draft SMS to +8801700000000',
            'created_at': '2026-12-08T00:00:00Z',
            'approval_hash': approvalHash,
          }),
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
        urlLauncher: (uri) async {
          launchedUris.add(uri);
          return true;
        },
      ),
    );
    await tester.pumpAndSettle();

    await tester.enterText(find.byType(TextField).first, 'Text +8801700000000 Hello from NEXUS');
    await tester.tap(find.text('Plan'));
    await tester.pumpAndSettle();

    expect(find.textContaining('+8801700000000'), findsWidgets);
    expect(find.textContaining('Hello from NEXUS'), findsWidgets);
    expect(launchedUris, isEmpty);

    await tester.tap(find.text('Approve & Execute'));
    await tester.pumpAndSettle();
    expect(find.text('Confirm Device Action'), findsOneWidget);
    await tester.tap(find.text('Cancel'));
    await tester.pumpAndSettle();

    expect(approveCalls, equals(0));
    expect(launchedUris, isEmpty);

    await tester.tap(find.text('Approve & Execute'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Confirm Action'));
    await tester.pumpAndSettle();

    expect(approveCalls, equals(1));
    expect(sentApprovalHash, equals(approvalHash));
    expect(launchedUris.length, equals(1));
    expect(launchedUris.first.scheme, equals('sms'));
  });
}
