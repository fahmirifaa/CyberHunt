import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:portguard_mobile/main.dart';

void main() {
  testWidgets('CyberHunt app renders', (WidgetTester tester) async {
    await tester.pumpWidget(const CyberHuntApp());
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('SCANNER'), findsWidgets);
    expect(find.byIcon(Icons.menu), findsWidgets);
  });
}
