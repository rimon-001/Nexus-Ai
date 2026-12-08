import 'package:flutter/material.dart';
import 'package:mobile/core/api/nexus_api_client.dart';

class MemoryScreen extends StatefulWidget {
  final NexusApiClient api;

  const MemoryScreen({super.key, required this.api});

  @override
  State<MemoryScreen> createState() => _MemoryScreenState();
}

class _MemoryScreenState extends State<MemoryScreen> {
  static const _categories = [
    'explicit_note',
    'preference',
    'stable_context',
    'project_goal',
    'ongoing_task',
    'temporary_fact',
    'person_relationship',
  ];

  final _searchController = TextEditingController();
  List<Map<String, dynamic>> _items = [];
  String? _selectedCategory;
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
      final list = await widget.api.listMemories(
        category: _selectedCategory,
        query: _searchController.text,
      );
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

  Future<void> _openEditor([Map<String, dynamic>? existing]) async {
    final result = await showDialog<Map<String, dynamic>>(
      context: context,
      builder: (_) => _MemoryEditorDialog(existing: existing),
    );
    if (result == null) return;
    try {
      if (existing == null) {
        await widget.api.createMemory(
          title: result['title'] as String,
          content: result['content'] as String,
          category: result['category'] as String,
          sensitivity: result['sensitivity'] as String,
          tags: (result['tags'] as List<String>),
        );
      } else {
        await widget.api.updateMemory(
          existing['memory_id'] as String,
          title: result['title'] as String,
          content: result['content'] as String,
          category: result['category'] as String,
          sensitivity: result['sensitivity'] as String,
          tags: (result['tags'] as List<String>),
        );
      }
      await _load();
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
      }
    }
  }

  Future<void> _deleteMemory(Map<String, dynamic> item) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Delete Memory?'),
        content: Text('Remove "${item['title']}"? It will no longer appear in assistant context.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('Delete')),
        ],
      ),
    );
    if (ok != true) return;
    try {
      await widget.api.deleteMemory(item['memory_id'] as String);
      await _load();
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Memory'),
        actions: [IconButton(icon: const Icon(Icons.refresh), onPressed: _load)],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: () => _openEditor(),
        icon: const Icon(Icons.add),
        label: const Text('Add Memory'),
      ),
      body: Column(
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 8, 12, 4),
            child: TextField(
              controller: _searchController,
              decoration: InputDecoration(
                hintText: 'Search memories...',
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
          SizedBox(
            height: 44,
            child: ListView(
              scrollDirection: Axis.horizontal,
              padding: const EdgeInsets.symmetric(horizontal: 12),
              children: [
                Padding(
                  padding: const EdgeInsets.only(right: 6),
                  child: ChoiceChip(
                    label: const Text('All'),
                    selected: _selectedCategory == null,
                    onSelected: (_) {
                      setState(() => _selectedCategory = null);
                      _load();
                    },
                  ),
                ),
                ..._categories.map(
                  (c) => Padding(
                    padding: const EdgeInsets.only(right: 6),
                    child: ChoiceChip(
                      label: Text(c.replaceAll('_', ' ')),
                      selected: _selectedCategory == c,
                      onSelected: (_) {
                        setState(() => _selectedCategory = c);
                        _load();
                      },
                    ),
                  ),
                ),
              ],
            ),
          ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
            child: Row(
              children: [
                const Icon(Icons.privacy_tip_outlined, size: 16),
                const SizedBox(width: 6),
                Expanded(
                  child: Text(
                    'PRIVATE memories are excluded from automatic assistant context. Temporary facts expire after 30 days.',
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                ),
              ],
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
                        ? const Center(child: Text('No memories found.'))
                        : RefreshIndicator(
                            onRefresh: _load,
                            child: ListView.builder(
                              padding: const EdgeInsets.only(bottom: 88, top: 4),
                              itemCount: _items.length,
                              itemBuilder: (ctx, i) {
                                final item = _items[i];
                                final sensitivity = item['sensitivity'] as String? ?? 'normal';
                                final category = item['category'] as String? ?? 'explicit_note';
                                return Card(
                                  margin: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
                                  child: ListTile(
                                    title: Text(item['title'] as String? ?? ''),
                                    subtitle: Column(
                                      crossAxisAlignment: CrossAxisAlignment.start,
                                      children: [
                                        const SizedBox(height: 4),
                                        Text(item['content'] as String? ?? ''),
                                        const SizedBox(height: 6),
                                        Wrap(
                                          spacing: 6,
                                          children: [
                                            Chip(
                                              label: Text(category.replaceAll('_', ' ')),
                                              visualDensity: VisualDensity.compact,
                                            ),
                                            Chip(
                                              label: Text(sensitivity.toUpperCase()),
                                              visualDensity: VisualDensity.compact,
                                            ),
                                          ],
                                        ),
                                      ],
                                    ),
                                    trailing: PopupMenuButton<String>(
                                      onSelected: (act) {
                                        if (act == 'edit') _openEditor(item);
                                        if (act == 'delete') _deleteMemory(item);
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

class _MemoryEditorDialog extends StatefulWidget {
  final Map<String, dynamic>? existing;

  const _MemoryEditorDialog({this.existing});

  @override
  State<_MemoryEditorDialog> createState() => _MemoryEditorDialogState();
}

class _MemoryEditorDialogState extends State<_MemoryEditorDialog> {
  static const _categories = [
    'explicit_note',
    'preference',
    'stable_context',
    'project_goal',
    'ongoing_task',
    'temporary_fact',
    'person_relationship',
  ];
  static const _sensitivities = ['normal', 'sensitive', 'private'];

  late final TextEditingController _titleCtrl;
  late final TextEditingController _contentCtrl;
  late final TextEditingController _tagsCtrl;
  late String _category;
  late String _sensitivity;

  @override
  void initState() {
    super.initState();
    _titleCtrl = TextEditingController(text: widget.existing?['title'] as String? ?? '');
    _contentCtrl = TextEditingController(text: widget.existing?['content'] as String? ?? '');
    _tagsCtrl = TextEditingController(
      text: ((widget.existing?['tags'] as List?) ?? const []).join(', '),
    );
    _category = widget.existing?['category'] as String? ?? 'explicit_note';
    _sensitivity = widget.existing?['sensitivity'] as String? ?? 'normal';
  }

  @override
  void dispose() {
    _titleCtrl.dispose();
    _contentCtrl.dispose();
    _tagsCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text(widget.existing == null ? 'Add Memory' : 'Edit Memory'),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            TextField(
              controller: _titleCtrl,
              decoration: const InputDecoration(labelText: 'Title'),
            ),
            const SizedBox(height: 8),
            TextField(
              controller: _contentCtrl,
              maxLines: 3,
              decoration: const InputDecoration(labelText: 'Content'),
            ),
            const SizedBox(height: 8),
            TextField(
              controller: _tagsCtrl,
              decoration: const InputDecoration(labelText: 'Tags (comma-separated)'),
            ),
            const SizedBox(height: 12),
            const Text('Category', style: TextStyle(fontWeight: FontWeight.w600)),
            const SizedBox(height: 4),
            Wrap(
              spacing: 6,
              runSpacing: 4,
              children: _categories.map((c) {
                return ChoiceChip(
                  label: Text(c.replaceAll('_', ' ')),
                  selected: _category == c,
                  onSelected: (_) => setState(() => _category = c),
                );
              }).toList(),
            ),
            const SizedBox(height: 12),
            const Text('Sensitivity', style: TextStyle(fontWeight: FontWeight.w600)),
            const SizedBox(height: 4),
            Wrap(
              spacing: 6,
              children: _sensitivities.map((s) {
                return ChoiceChip(
                  label: Text(s.toUpperCase()),
                  selected: _sensitivity == s,
                  onSelected: (_) => setState(() => _sensitivity = s),
                );
              }).toList(),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
        FilledButton(
          onPressed: () {
            if (_titleCtrl.text.trim().isEmpty || _contentCtrl.text.trim().isEmpty) return;
            final tags = _tagsCtrl.text
                .split(',')
                .map((t) => t.trim())
                .where((t) => t.isNotEmpty)
                .toList();
            Navigator.pop(context, {
              'title': _titleCtrl.text.trim(),
              'content': _contentCtrl.text.trim(),
              'category': _category,
              'sensitivity': _sensitivity,
              'tags': tags,
            });
          },
          child: const Text('Save'),
        ),
      ],
    );
  }
}
