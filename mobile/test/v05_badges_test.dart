import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:mobile/main.dart';

void main() {
  testWidgets('VerificationBadge renders v0.5 verification states', (tester) async {
    await tester.pumpWidget(
      const MaterialApp(
        home: Scaffold(
          body: Column(
            children: [
              VerificationBadge(status: 'verified_completed'),
              VerificationBadge(status: 'submitted'),
              VerificationBadge(status: 'partially_completed'),
              VerificationBadge(status: 'failed'),
              VerificationBadge(status: 'unknown'),
            ],
          ),
        ),
      ),
    );

    expect(find.text('Verified'), findsOneWidget);
    expect(find.text('Submitted'), findsOneWidget);
    expect(find.text('Partial'), findsOneWidget);
    expect(find.text('Failed'), findsOneWidget);
    expect(find.text('Unknown'), findsOneWidget);
  });
}
