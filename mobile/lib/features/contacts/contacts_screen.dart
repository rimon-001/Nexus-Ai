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
    final aliasCtrl = TextEditingController(text: existing?['alias'] as String? ?? '');
    final nameCtrl = TextEditingController(text: existing?['display_name'] as String? ?? '');
    final phoneCtrl = TextEditingController(text: existing?['phone_number'] as String? ?? '');
    final relCtrl = TextEditingController(text: existing?['relationship_label'] as String? ?? '');
    final notesCtrl = TextEditingController(text: existing?['notes'] as String? ?? '');

    final saved = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(existing == null ? 'Add Contact Alias' : 'Edit Contact Alias'),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              TextField(
                controller: aliasCtrl,
                decoration: const InputDecoration(labelText: 'Alias (e.g., Dad, Rafi)'),
              ),
              TextField(
                controller: nameCtrl,
                decoration: const InputDecoration(labelText: 'Display Name'),
              ),
              TextField(
                controller: phoneCtrl,
                keyboardType: TextInputType.phone,
                decoration: const InputDecoration(labelText: 'Phone Number'),
              ),
              TextField(
                controller: relCtrl,
                decoration: const InputDecoration(labelText: 'Relationship (optional)'),
              ),
              TextField(
                controller: notesCtrl,
                decoration: const InputDecoration(labelText: 'Notes (optional)'),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('Save')),
        ],
      ),
    );

    if (saved == true &&
        aliasCtrl.text.trim().isNotEmpty &&
        nameCtrl.text.trim().isNotEmpty &&
        phoneCtrl.text.trim().isNotEmpty) {
      try {
        if (existing == null) {
          await widget.api.createContact(
            alias: aliasCtrl.text,
            displayName: nameCtrl.text,
            phoneNumber: phoneCtrl.text,
            relationshipLabel: relCtrl.text,
            notes: notesCtrl.text,
          );
        } else {
          await widget.api.updateContact(
            existing['contact_id'] as String,
            alias: aliasCtrl.text,
            displayName: nameCtrl.text,
            phoneNumber: phoneCtrl.text,
            relationshipLabel: relCtrl.text,
            notes: notesCtrl.text,
          );
        }
        await _load();
      } catch (e) {
        if (mounted) {
          ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
        }
      }
    }

    aliasCtrl.dispose();
    nameCtrl.dispose();
    phoneCtrl.dispose();
    relCtrl.dispose();
    notesCtrl.dispose();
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
