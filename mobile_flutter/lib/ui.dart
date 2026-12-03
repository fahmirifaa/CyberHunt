import 'package:flutter/material.dart';

import 'app_state.dart';

/// Gerbang izin audit. Dipakai sebelum aksi jaringan aktif.
Future<bool> requireAuthorization(BuildContext context) async {
  if (appState.authorized) return true;
  final ok = await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (_) => const _AuthDialog(),
      ) ??
      false;
  if (ok) await appState.setAuthorized(true);
  return ok;
}

class _AuthDialog extends StatefulWidget {
  const _AuthDialog();

  @override
  State<_AuthDialog> createState() => _AuthDialogState();
}

class _AuthDialogState extends State<_AuthDialog> with SingleTickerProviderStateMixin {
  late final AnimationController _pulse = AnimationController(vsync: this, duration: const Duration(milliseconds: 1200))..repeat(reverse: true);
  bool _checked = false;

  @override
  void dispose() {
    _pulse.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      backgroundColor: kCard,
      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(20), side: const BorderSide(color: kBorder)),
      title: Row(children: [
        AnimatedBuilder(
          animation: _pulse,
          builder: (_, __) => Transform.scale(
            scale: 0.88 + _pulse.value * 0.12,
            child: Icon(Icons.verified_user, color: Color.lerp(kNeon, kCyan, _pulse.value), size: 26),
          ),
        ),
        const SizedBox(width: 10),
        const Expanded(child: Text('Konfirmasi Izin Audit', style: TextStyle(color: kText, fontSize: 17))),
      ]),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text('Gunakan CyberHunt hanya pada sistem yang kamu miliki atau memiliki izin tertulis untuk diaudit.', style: TextStyle(color: kMuted, height: 1.5)),
            const SizedBox(height: 14),
            CheckboxListTile(
              value: _checked,
              onChanged: (v) => setState(() => _checked = v ?? false),
              title: const Text('Saya memiliki izin untuk mengaudit target ini', style: TextStyle(color: kText, fontSize: 13)),
              controlAffinity: ListTileControlAffinity.leading,
              activeColor: kNeon,
              checkColor: Color(0xFF03150D),
              contentPadding: EdgeInsets.zero,
            ),
          ],
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('Batal')),
        FilledButton(
          onPressed: _checked ? () => Navigator.pop(context, true) : null,
          style: FilledButton.styleFrom(backgroundColor: kNeon, foregroundColor: Color(0xFF03150D)),
          child: const Text('Lanjut'),
        ),
      ],
    );
  }
}

const Color kBg = Color(0xFF070C16);
const Color kCard = Color(0xFF101A2C);
const Color kCard2 = Color(0xFF0C1424);
const Color kBorder = Color(0xFF22304A);
const Color kText = Color(0xFFE6EEF9);
const Color kMuted = Color(0xFF94A3B8);
const Color kNeon = Color(0xFF00FF88);
const Color kCyan = Color(0xFF38BDF8);
const Color kRed = Color(0xFFEF4444);
const Color kAmber = Color(0xFFF59E0B);

class NeonCard extends StatelessWidget {
  final Widget child;
  final EdgeInsetsGeometry padding;
  const NeonCard({super.key, required this.child, this.padding = const EdgeInsets.all(16)});

  @override
  Widget build(BuildContext context) => Container(
        width: double.infinity,
        padding: padding,
        decoration: BoxDecoration(
          color: kCard,
          borderRadius: BorderRadius.circular(18),
          border: Border.all(color: kBorder),
          boxShadow: [BoxShadow(color: kNeon.withOpacity(0.05), blurRadius: 18, offset: const Offset(0, 6))],
        ),
        child: Material(type: MaterialType.transparency, child: child),
      );
}

class SectionLabel extends StatelessWidget {
  final String text;
  const SectionLabel(this.text, {super.key});

  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.only(bottom: 8, top: 4),
        child: Text(text.toUpperCase(), style: const TextStyle(color: kCyan, fontWeight: FontWeight.w700, fontSize: 11, letterSpacing: 1.1)),
      );
}

class NeonButton extends StatelessWidget {
  final String label;
  final IconData? icon;
  final VoidCallback? onPressed;
  final bool primary;
  const NeonButton(this.label, {super.key, this.icon, this.onPressed, this.primary = true});

  @override
  Widget build(BuildContext context) => SizedBox(
        height: 52,
        child: ElevatedButton.icon(
          onPressed: onPressed,
          icon: Icon(icon ?? Icons.arrow_forward, size: 18),
          label: Text(label),
          style: ElevatedButton.styleFrom(
            backgroundColor: primary ? kNeon : kCard2,
            foregroundColor: primary ? const Color(0xFF03150D) : kText,
            disabledBackgroundColor: kCard2,
            disabledForegroundColor: kMuted,
            shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14), side: BorderSide(color: primary ? kNeon : kBorder)),
          ),
        ),
      );
}

Widget statusPill(String text, Color color) => Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
      decoration: BoxDecoration(color: color.withOpacity(0.12), borderRadius: BorderRadius.circular(20), border: Border.all(color: color.withOpacity(0.5))),
      child: Text(text, style: TextStyle(color: color, fontSize: 11, fontWeight: FontWeight.w700)),
    );
