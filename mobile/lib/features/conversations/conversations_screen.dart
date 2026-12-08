import 'package:flutter/material.dart';
import 'package:mobile/core/api/nexus_api_client.dart';

class ConversationsScreen extends StatefulWidget {
  final NexusApiClient api;
  final String? activeConversationId;
  final void Function(String? id, String? title) onSelectActive;

  const ConversationsScreen({
    super.key,
    required this.api,
    required this.activeConversationId,
    required this.onSelectActive,
  });

  @override
  State<ConversationsScreen> createState() => _ConversationsScreenState();
}

class _ConversationsScreenState extends State<ConversationsScreen> {
  List<Map<String, dynamic>> _items = [];
  bool _loading = true;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final list = await widget.api.listConversations();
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

  Future<void> _createDialog() async {
    final title = await showDialog<String>(
      context: context,
      builder: (_) => const _ConversationTitleDialog(
        dialogTitle: 'New Conversation',
        labelText: 'Title (optional)',
        hintText: 'e.g., Project Planning',
        confirmLabel: 'Create',
      ),
    );
    if (title == null) return;
    try {
      final created = await widget.api.createConversation(title: title);
      if (!mounted) return;
      widget.onSelectActive(
        created['conversation_id'] as String?,
        created['title'] as String?,
      );
      await _load();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
    }
  }

  Future<void> _renameDialog(Map<String, dynamic> conv) async {
    final updatedTitle = await showDialog<String>(
      context: context,
      builder: (_) => _ConversationTitleDialog(
        dialogTitle: 'Rename Conversation',
        labelText: 'Title',
        confirmLabel: 'Save',
        initialValue: conv['title'] as String? ?? '',
      ),
    );
    if (updatedTitle == null || updatedTitle.trim().isEmpty) return;
    try {
      final id = conv['conversation_id'] as String;
      await widget.api.renameConversation(id, updatedTitle);
      if (!mounted) return;
      if (widget.activeConversationId == id) {
        widget.onSelectActive(id, updatedTitle.trim());
      }
      await _load();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
    }
  }

  Future<void> _deleteConversation(Map<String, dynamic> conv) async {
    final id = conv['conversation_id'] as String;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Delete Conversation?'),
        content: Text('Archive "${conv['title'] ?? 'Conversation'}" from active history?'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
          FilledButton(onPressed: () => Navigator.pop(ctx, true), child: const Text('Delete')),
        ],
      ),
    );
    if (confirmed != true) return;
    try {
      await widget.api.deleteConversation(id);
      if (!mounted) return;
      if (widget.activeConversationId == id) {
        widget.onSelectActive(null, null);
      }
      await _load();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
    }
  }

  void _openDetail(Map<String, dynamic> conv) {
    Navigator.of(context)
        .push(
          MaterialPageRoute(
            builder: (_) => ConversationDetailScreen(
              api: widget.api,
              conversationId: conv['conversation_id'] as String,
              title: conv['title'] as String? ?? 'Conversation',
              onSetActive: () {
                widget.onSelectActive(
                  conv['conversation_id'] as String,
                  conv['title'] as String?,
                );
              },
            ),
          ),
        )
        .then((_) => _load());
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Conversations'),
        actions: [
          IconButton(icon: const Icon(Icons.refresh), onPressed: _load),
        ],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: _createDialog,
        icon: const Icon(Icons.add_comment_outlined),
        label: const Text('New Chat'),
      ),
      body: _loading
          ? const Center(child: CircularProgressIndicator())
          : _error != null
              ? Center(
                  child: Padding(
                    padding: const EdgeInsets.all(24),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(_error!, textAlign: TextAlign.center),
                        const SizedBox(height: 12),
                        FilledButton(onPressed: _load, child: const Text('Retry')),
                      ],
                    ),
                  ),
                )
              : _items.isEmpty
                  ? const Center(
                      child: Text('No conversations yet. Tap "New Chat" to start one.'),
                    )
                  : RefreshIndicator(
                      onRefresh: _load,
                      child: ListView.builder(
                        padding: const EdgeInsets.only(bottom: 88, top: 8),
                        itemCount: _items.length,
                        itemBuilder: (ctx, i) {
                          final conv = _items[i];
                          final id = conv['conversation_id'] as String;
                          final isActive = id == widget.activeConversationId;
                          final count = conv['message_count'] ?? 0;
                          return Card(
                            margin: const EdgeInsets.symmetric(horizontal: 12, vertical: 4),
                            child: ListTile(
                              leading: Icon(
                                isActive ? Icons.chat_bubble : Icons.chat_bubble_outline,
                                color: isActive ? Theme.of(context).colorScheme.primary : null,
                              ),
                              title: Text(conv['title'] as String? ?? 'New Conversation'),
                              subtitle: Text(
                                '$count messages${isActive ? ' • Active in Assistant' : ''}',
                              ),
                              onTap: () => _openDetail(conv),
                              trailing: PopupMenuButton<String>(
                                onSelected: (action) {
                                  if (action == 'active') {
                                    widget.onSelectActive(id, conv['title'] as String?);
                                    ScaffoldMessenger.of(context).showSnackBar(
                                      SnackBar(
                                        content: Text('Active conversation: ${conv['title']}'),
                                      ),
                                    );
                                  } else if (action == 'rename') {
                                    _renameDialog(conv);
                                  } else if (action == 'delete') {
                                    _deleteConversation(conv);
                                  }
                                },
                                itemBuilder: (_) => const [
                                  PopupMenuItem(value: 'active', child: Text('Use in Assistant')),
                                  PopupMenuItem(value: 'rename', child: Text('Rename')),
                                  PopupMenuItem(value: 'delete', child: Text('Delete')),
                                ],
                              ),
                            ),
                          );
                        },
                      ),
                    ),
    );
  }
}

class _ConversationTitleDialog extends StatefulWidget {
  final String dialogTitle;
  final String labelText;
  final String? hintText;
  final String confirmLabel;
  final String initialValue;

  const _ConversationTitleDialog({
    required this.dialogTitle,
    required this.labelText,
    required this.confirmLabel,
    this.hintText,
    this.initialValue = '',
  });

  @override
  State<_ConversationTitleDialog> createState() => _ConversationTitleDialogState();
}

class _ConversationTitleDialogState extends State<_ConversationTitleDialog> {
  late final TextEditingController _controller;

  @override
  void initState() {
    super.initState();
    _controller = TextEditingController(text: widget.initialValue);
  }

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: Text(widget.dialogTitle),
      content: TextField(
        controller: _controller,
        decoration: InputDecoration(
          labelText: widget.labelText,
          hintText: widget.hintText,
        ),
        onSubmitted: (_) => Navigator.pop(context, _controller.text),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: const Text('Cancel')),
        FilledButton(
          onPressed: () => Navigator.pop(context, _controller.text),
          child: Text(widget.confirmLabel),
        ),
      ],
    );
  }
}

class ConversationDetailScreen extends StatefulWidget {
  final NexusApiClient api;
  final String conversationId;
  final String title;
  final VoidCallback onSetActive;

  const ConversationDetailScreen({
    super.key,
    required this.api,
    required this.conversationId,
    required this.title,
    required this.onSetActive,
  });

  @override
  State<ConversationDetailScreen> createState() => _ConversationDetailScreenState();
}

class _ConversationDetailScreenState extends State<ConversationDetailScreen> {
  final _inputController = TextEditingController();
  List<Map<String, dynamic>> _messages = [];
  bool _loading = true;
  bool _sending = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void dispose() {
    _inputController.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final list = await widget.api.listMessages(widget.conversationId);
      if (!mounted) return;
      setState(() {
        _messages = list;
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

  Future<void> _send() async {
    final text = _inputController.text.trim();
    if (text.isEmpty || _sending) return;
    setState(() => _sending = true);
    try {
      await widget.api.postMessage(widget.conversationId, text);
      _inputController.clear();
      await _load();
    } catch (e) {
      if (!mounted) return;
      ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(e.toString())));
    } finally {
      if (mounted) setState(() => _sending = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: Text(widget.title),
        actions: [
          TextButton.icon(
            onPressed: () {
              widget.onSetActive();
              ScaffoldMessenger.of(context).showSnackBar(
                const SnackBar(content: Text('Linked to Assistant tab.')),
              );
            },
            icon: const Icon(Icons.link),
            label: const Text('Use'),
          ),
        ],
      ),
      body: Column(
        children: [
          Expanded(
            child: _loading
                ? const Center(child: CircularProgressIndicator())
                : _error != null
                    ? Center(child: Text(_error!))
                    : _messages.isEmpty
                        ? const Center(child: Text('No messages in this conversation yet.'))
                        : ListView.builder(
                            padding: const EdgeInsets.all(12),
                            itemCount: _messages.length,
                            itemBuilder: (ctx, i) {
                              final msg = _messages[i];
                              final role = msg['role'] as String? ?? 'user';
                              final isUser = role == 'user';
                              return Align(
                                alignment: isUser ? Alignment.centerRight : Alignment.centerLeft,
                                child: Container(
                                  margin: const EdgeInsets.symmetric(vertical: 4),
                                  padding: const EdgeInsets.all(12),
                                  constraints: const BoxConstraints(maxWidth: 320),
                                  decoration: BoxDecoration(
                                    color: isUser
                                        ? Theme.of(context).colorScheme.primaryContainer
                                        : Theme.of(context).colorScheme.surfaceContainerHighest,
                                    borderRadius: BorderRadius.circular(12),
                                  ),
                                  child: Column(
                                    crossAxisAlignment: CrossAxisAlignment.start,
                                    children: [
                                      Text(
                                        role.toUpperCase(),
                                        style: Theme.of(context).textTheme.labelSmall,
                                      ),
                                      const SizedBox(height: 4),
                                      Text(msg['content'] as String? ?? ''),
                                    ],
                                  ),
                                ),
                              );
                            },
                          ),
          ),
          SafeArea(
            child: Padding(
              padding: const EdgeInsets.all(8),
              child: Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: _inputController,
                      decoration: const InputDecoration(
                        hintText: 'Add a note or turn...',
                        border: OutlineInputBorder(),
                        isDense: true,
                      ),
                      onSubmitted: (_) => _send(),
                    ),
                  ),
                  const SizedBox(width: 8),
                  IconButton.filled(
                    onPressed: _sending ? null : _send,
                    icon: const Icon(Icons.send),
                  ),
                ],
              ),
            ),
          ),
        ],
      ),
    );
  }
}
