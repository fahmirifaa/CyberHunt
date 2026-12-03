import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:portguard_mobile/app_state.dart';
import 'package:portguard_mobile/main.dart';

void main() {
  testWidgets('CyberHunt app renders', (WidgetTester tester) async {
    appState.authorized = true;
    appState.initialized = true;
    await tester.pumpWidget(const CyberHuntApp());
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.byType(CyberHuntSplash), findsOneWidget);

    await tester.pump(const Duration(milliseconds: 1700));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('SCANNER'), findsWidgets);
    expect(find.byIcon(Icons.menu), findsWidgets);
  });
}
