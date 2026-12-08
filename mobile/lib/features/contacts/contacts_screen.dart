import 'package:flutter/material.dart';
import 'package:mobile/core/api/nexus_api_client.dart';

class ContactsScreen extends StatefulWidget {
  final NexusApiClient api;

  const ContactsScreen({super.key, required this.api});

  @override
  State<ContactsScreen> createState() => _ContactsScreenState();
}

class _ContactsScreenState extends State<ContactsScreen> {
  final _searchController = TextEditingController();
  List<Map<String, dynamic>> _items = [];
  bool _loading = true;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _searchController.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final list = await widget.api.listContacts(query: _searchController.text);
      if (!mounted) return;
      setState(() {
        _items = list;
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _loading = false;
      });
    }
  }

  Map<String, int> _aliasCounts() {
    final counts = <String, int>{};
    for (final item in _items) {
      final norm = (item['alias'] as String? ?? '').trim().toLowerCase();
      counts[norm] = (counts[norm] ?? 0) + 1;
    }
    return counts;
  }

  Future<void> _openEditor([Map<String, dynamic>? existing]) async {
    final result = await showDialog<Map<String, String>>(
      context: context,
      builder: (_) => _ContactEditorDialog(existing: existing),
    );
    if (result == null) return;
    try {
      if (existing == null) {
        await widget.api.createContact(
          alias: result['alias']!,
          displayName: result['display_name']!,
          phoneNumber: result['phone_number']!,
          relationshipLabel: result['relationship_label'],
          notes: result['notes'],
        );
      } else {
        await widget.api.updateContact(
          existing['contact_id'] as String,
          alias: result['alias'],
          displayName: result['display_name'],
          phoneNumber: result['phone_number'],
          relationshipLabel: result['relationship_label'],
          notes: result['notes'],
        );
      }
      await _load();
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
      }
    }
  }

  Future<void> _deleteContact(Map<String, dynamic> item) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Delete Contact?'),
        content: Text('Remove "${item['display_name']}" (${item['alias']})?'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('Delete')),
        ],
      ),
    );
    if (ok != true) return;
    try {
      await widget.api.deleteContact(item['contact_id'] as String);
      await _load();
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final aliasCounts = _aliasCounts();
    return Scaffold(
      appBar: AppBar(
        title: const Text('Contacts'),
        actions: [IconButton(icon: const Icon(Icons.refresh), onPressed: _load)],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: () => _openEditor(),
        icon: const Icon(Icons.person_add_alt_1),
        label: const Text('Add Contact'),
      ),
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 8, 12, 4),
            child: TextField(
              controller: _searchController,
              decoration: InputDecoration(
                hintText: 'Search alias, name, or phone...',
                prefixIcon: const Icon(Icons.search),
                suffixIcon: IconButton(
                  icon: const Icon(Icons.arrow_forward),
                  onPressed: _load,
                ),
                border: const OutlineInputBorder(),
                isDense: true,
              ),
              onSubmitted: (_) => _load(),
            ),
          ),
          Expanded(
            child: _loading
                ? const Center(child: CircularProgressIndicator())
                : _error != null
                    ? Center(
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Text(_error!, textAlign: TextAlign.center),
                            const SizedBox(height: 8),
                            FilledButton(onPressed: _load, child: const Text('Retry')),
                          ],
                        ),
                      )
                    : _items.isEmpty
                        ? const Center(child: Text('No saved contact aliases yet.'))
                        : RefreshIndicator(
                            onRefresh: _load,
                            child: ListView.builder(
                              padding: const EdgeInsets.only(bottom: 88, top: 4),
                              itemCount: _items.length,
                              itemBuilder: (ctx, i) {
                                final item = _items[i];
                                final alias = item['alias'] as String? ?? '';
                                final isAmbiguous = (aliasCounts[alias.trim().toLowerCase()] ?? 0) > 1;
                                return Card(
                                  margin: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
                                  child: ListTile(
                                    leading: const CircleAvatar(child: Icon(Icons.person)),
                                    title: Text(item['display_name'] as String? ?? ''),
                                    subtitle: Column(
                                      crossAxisAlignment: CrossAxisAlignment.start,
                                      children: [
                                        Text('Alias: $alias • ${item['phone_number'] ?? ''}'),
                                        if (isAmbiguous)
                                          const Padding(
                                            padding: EdgeInsets.only(top: 4),
                                            child: Text(
                                              'Ambiguous alias — NEXUS will ask for clarification',
                                              style: TextStyle(color: Colors.amber, fontSize: 12),
                                            ),
                                          ),
                                      ],
                                    ),
                                    trailing: PopupMenuButton<String>(
                                      onSelected: (act) {
                                        if (act == 'edit') _openEditor(item);
                                        if (act == 'delete') _deleteContact(item);
                                      },
                                      itemBuilder: (_) => const [
                                        PopupMenuItem(value: 'edit', child: Text('Edit')),
                                        PopupMenuItem(value: 'delete', child: Text('Delete')),
                                      ],
                                    ),
                                  ),
                                );
                              },
                            ),
                          ),
          ),
        ],
      ),
    );
  }
}

class _ContactEditorDialog extends StatefulWidget {
  final Map<String, dynamic>? existing;

  const _ContactEditorDialog({this.existing});

  @override
  State<_ContactEditorDialog> createState() => _ContactEditorDialogState();
}

class _ContactEditorDialogState extends State<_ContactEditorDialog> {
  late final TextEditingController _aliasCtrl;
  late final TextEditingController _nameCtrl;
  late final TextEditingController _phoneCtrl;
  late final TextEditingController _relCtrl;
  late final TextEditingController _notesCtrl;

  @override
  void initState() {
    super.initState();
    _aliasCtrl = TextEditingController(text: widget.existing?['alias'] as String? ?? '');
    _nameCtrl = TextEditingController(text: widget.existing?['display_name'] as String? ?? '');
    _phoneCtrl = TextEditingController(text: widget.existing?['phone_number'] as String? ?? '');
    _relCtrl = TextEditingController(text: widget.existing?['relationship_label'] as String? ?? '');
    _notesCtrl = TextEditingController(text: widget.existing?['notes'] as String? ?? '');
  }

  @override
  void dispose() {
    _aliasCtrl.dispose();
    _nameCtrl.dispose();
    _phoneCtrl.dispose();
    _relCtrl.dispose();
    _notesCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text(widget.existing == null ? 'Add Contact Alias' : 'Edit Contact Alias'),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            TextField(
              controller: _aliasCtrl,
              decoration: const InputDecoration(labelText: 'Alias (e.g., Dad, Rafi)'),
            ),
            TextField(
              controller: _nameCtrl,
              decoration: const InputDecoration(labelText: 'Display Name'),
            ),
            TextField(
              controller: _phoneCtrl,
              keyboardType: TextInputType.phone,
              decoration: const InputDecoration(labelText: 'Phone Number'),
            ),
            TextField(
              controller: _relCtrl,
              decoration: const InputDecoration(labelText: 'Relationship (optional)'),
            ),
            TextField(
              controller: _notesCtrl,
              decoration: const InputDecoration(labelText: 'Notes (optional)'),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
        FilledButton(
          onPressed: () {
            if (_aliasCtrl.text.trim().isEmpty ||
                _nameCtrl.text.trim().isEmpty ||
                _phoneCtrl.text.trim().isEmpty) {
              return;
            }
            Navigator.pop(context, {
              'alias': _aliasCtrl.text.trim(),
              'display_name': _nameCtrl.text.trim(),
              'phone_number': _phoneCtrl.text.trim(),
              'relationship_label': _relCtrl.text.trim(),
              'notes': _notesCtrl.text.trim(),
            });
          },
          child: const Text('Save'),
        ),
      ],
    );
  }
}
