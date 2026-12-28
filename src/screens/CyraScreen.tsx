import React, { useEffect, useRef, useState } from 'react';
import {
  Sparkles,
  Send,
  Paperclip,
  Mic,
  MicOff,
  X,
  Plus,
  Trash2,
  ShieldAlert,
  CheckCircle2,
  Bookmark,
  LifeBuoy,
  MessageSquare,
} from 'lucide-react';
import { motion } from 'framer-motion';
import { CyraConversation, CyraMessage, ThreatFeedItem } from '../types';
import { apiClient } from '../services/api';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { useToast } from '../components/ui/Toast';
import { formatShortDate } from '../services/presentation';

interface CyraScreenProps {
  backendOnline: boolean;
  initialMediaContext?: ThreatFeedItem | null;
  onClearMediaContext?: () => void;
  onOpenHelp: () => void;
  onOpenCases: () => void;
}

const STARTER_PROMPTS = [
  'Someone offered me ₹5,000 daily for Telegram tasks.',
  'I already paid a scammer via UPI — what should I do?',
  'A courier SMS says my parcel is held at customs.',
  'Explain how to spot a fake UPI collect request.',
];

export function CyraScreen({
  backendOnline,
  initialMediaContext,
  onClearMediaContext,
  onOpenHelp,
  onOpenCases,
}: CyraScreenProps) {
  const { notify } = useToast();
  const [conversations, setConversations] = useState<CyraConversation[]>([]);
  const [activeConvId, setActiveConvId] = useState<string>('');
  const [messages, setMessages] = useState<CyraMessage[]>([]);
  const [input, setInput] = useState('');
  const [mediaContext, setMediaContext] = useState<ThreatFeedItem | null>(null);
  const [attachment, setAttachment] = useState<File | null>(null);
  const [attachPreview, setAttachPreview] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [listening, setListening] = useState(false);
  const [showSidebarMobile, setShowSidebarMobile] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const bottomRef = useRef<HTMLDivElement>(null);
  const recognitionRef = useRef<any>(null);

  const speechSupported =
    typeof window !== 'undefined' &&
    Boolean((window as any).SpeechRecognition || (window as any).webkitSpeechRecognition);

  useEffect(() => {
    apiClient.fetchCyraConversations().then((list) => {
      if (Array.isArray(list)) setConversations(list);
    });
  }, [backendOnline]);

  useEffect(() => {
    if (initialMediaContext) {
      setMediaContext(initialMediaContext);
      setInput(`Can you explain "${initialMediaContext.headline}" and how to protect myself?`);
      onClearMediaContext?.();
    }
  }, [initialMediaContext, onClearMediaContext]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, sending]);

  const handleLoadConv = async (cid: string) => {
    const conv = await apiClient.fetchCyraConversation(cid);
    if (conv) {
      setActiveConvId(cid);
      setMessages(conv.messages || []);
      setShowSidebarMobile(false);
    }
  };

  const handleNewChat = () => {
    setActiveConvId('');
    setMessages([]);
    setMediaContext(null);
    setAttachment(null);
    setAttachPreview(null);
    setShowSidebarMobile(false);
  };

  const handleDeleteConv = async (cid: string, e: React.MouseEvent) => {
    e.stopPropagation();
    await apiClient.deleteCyraConversation(cid);
    setConversations((prev) => prev.filter((c) => c.conversation_id !== cid));
    if (activeConvId === cid) handleNewChat();
  };

  const handlePickFile = (e: React.ChangeEvent<HTMLInputElement>) => {
    const picked = e.target.files?.[0];
    if (!picked) return;
    if (picked.size > 8 * 1024 * 1024) {
      notify('Attachment exceeds 8 MB limit.', 'error');
      return;
    }
    setAttachment(picked);
    if (picked.type.startsWith('image/')) {
      const reader = new FileReader();
      reader.onload = (ev) => setAttachPreview(typeof ev.target?.result === 'string' ? ev.target.result : null);
      reader.readAsDataURL(picked);
    } else {
      setAttachPreview(null);
    }
  };

  const toggleVoice = () => {
    if (!speechSupported) return;
    if (listening && recognitionRef.current) {
      recognitionRef.current.stop();
      setListening(false);
      return;
    }
    const SR = (window as any).SpeechRecognition || (window as any).webkitSpeechRecognition;
    const rec = new SR();
    rec.lang = 'en-IN';
    rec.interimResults = false;
    rec.onresult = (ev: any) => {
      const transcript = ev.results?.[0]?.[0]?.transcript || '';
      if (transcript) setInput((prev) => (prev ? `${prev} ${transcript}` : transcript));
    };
    rec.onend = () => setListening(false);
    rec.onerror = () => setListening(false);
    recognitionRef.current = rec;
    setListening(true);
    rec.start();
  };

  const sendMessage = async (overrideText?: string) => {
    const text = (overrideText ?? input).trim();
    if (!text && !attachment && !mediaContext) return;

    const userMsg: CyraMessage = {
      message_id: 'TEMP-' + Date.now(),
      role: 'user',
      content: text || (attachment ? `[Attached: ${attachment.name}]` : mediaContext?.headline || ''),
      meta: {},
      created_at: new Date().toISOString(),
    };
    setMessages((prev) => [...prev, userMsg]);
    if (!overrideText) setInput('');
    setSending(true);

    try {
      const fd = new FormData();
      fd.append('message', text);
      if (activeConvId) fd.append('conversation_id', activeConvId);
      if (mediaContext) {
        fd.append(
          'media_context_json',
          JSON.stringify({
            item_id: mediaContext.item_id,
            headline: mediaContext.headline,
            description: mediaContext.description,
            category: mediaContext.category,
            source_name: mediaContext.source_name,
            source_url: mediaContext.source_url,
            region: mediaContext.region,
            label: mediaContext.label,
          })
        );
      }
      if (attachment) fd.append('attachment', attachment);

      const res = await apiClient.cyraChat(fd);
      if (res?.conversation_id) setActiveConvId(res.conversation_id);
      if (res?.message) setMessages((prev) => [...prev, res.message]);
      setMediaContext(null);
      setAttachment(null);
      setAttachPreview(null);
      if (fileInputRef.current) fileInputRef.current.value = '';
      apiClient.fetchCyraConversations().then((list) => {
        if (Array.isArray(list)) setConversations(list);
      });
    } catch (err: any) {
      notify(err?.message || 'CYRA could not respond right now.', 'error');
    } finally {
      setSending(false);
    }
  };

  const handleSaveAsCase = async (msg: CyraMessage) => {
    const created = await apiClient.createIncident({
      title: msg.meta.mode === 'incident_response' ? 'CYRA Incident Response Case' : 'CYRA Scam Investigation',
      category: 'Suspicious Activity',
      severity: msg.meta.mode === 'incident_response' ? 'critical' : 'high',
      notes: msg.content.slice(0, 800),
    });
    if (created) {
      notify('Saved to My Cases.', 'success');
    }
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18, ease: 'easeOut' }}
      className="h-[calc(100vh-140px)] min-h-[540px] flex gap-4"
    >
      {/* Conversation History Column (desktop + mobile drawer) */}
      <aside
        className={`${
          showSidebarMobile ? 'fixed inset-0 z-50 flex bg-black/40 p-4' : 'hidden'
        } lg:static lg:flex lg:bg-transparent lg:p-0 w-full lg:w-[248px] flex-shrink-0`}
        onClick={() => setShowSidebarMobile(false)}
      >
        <div
          onClick={(e) => e.stopPropagation()}
          className="w-full max-w-[260px] lg:max-w-none bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] rounded-[14px] flex flex-col overflow-hidden"
          style={{ boxShadow: 'var(--sp-shadow-panel)' }}
        >
          <div className="p-3.5 border-b border-[var(--sp-border)] flex items-center justify-between gap-2">
            <span className="text-[13px] font-semibold text-[var(--sp-text-primary)]">Conversations</span>
            <Button variant="primary" size="sm" onClick={handleNewChat} icon={<Plus className="w-3.5 h-3.5" />}>
              New
            </Button>
          </div>
          <div className="flex-1 overflow-y-auto p-2 space-y-1">
            {conversations.length === 0 ? (
              <div className="px-3 py-8 text-center text-[12px] text-[var(--sp-text-muted)]">
                Your saved CYRA chats will appear here.
              </div>
            ) : (
              conversations.map((c) => (
                <div
                  key={c.conversation_id}
                  onClick={() => handleLoadConv(c.conversation_id)}
                  className={`group p-2.5 rounded-[8px] cursor-pointer flex items-start justify-between gap-2 transition-colors ${
                    activeConvId === c.conversation_id
                      ? 'bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)]'
                      : 'hover:bg-[var(--sp-bg-app)] text-[var(--sp-text-secondary)]'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="text-[12.5px] font-medium truncate text-[var(--sp-text-primary)]">{c.title}</div>
                    <div className="text-[10.5px] text-[var(--sp-text-muted)]">{formatShortDate(c.updated_at)}</div>
                  </div>
                  <button
                    type="button"
                    aria-label="Delete conversation"
                    onClick={(e) => handleDeleteConv(c.conversation_id, e)}
                    className="opacity-60 hover:opacity-100 text-[var(--sp-text-muted)] hover:text-[var(--sp-high)] p-0.5 cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </aside>

      {/* Main CYRA Chat Panel */}
      <section
        className="flex-1 min-w-0 bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] rounded-[14px] flex flex-col overflow-hidden"
        style={{ boxShadow: 'var(--sp-shadow-panel)' }}
      >
        {/* Header */}
        <div className="px-5 py-3.5 border-b border-[var(--sp-border)] flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <span className="w-9 h-9 rounded-full bg-gradient-to-br from-[#1D4ED8] to-[#0284C7] text-white flex items-center justify-center flex-shrink-0">
              <Sparkles className="w-4.5 h-4.5" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h1 className="text-[15.5px] font-bold text-[var(--sp-text-primary)] leading-none">CYRA</h1>
                <Badge variant={backendOnline ? 'low' : 'warning'}>
                  {backendOnline ? 'Connected' : 'Offline mode'}
                </Badge>
              </div>
              <p className="text-[12px] text-[var(--sp-text-muted)] mt-0.5 truncate">
                Your intelligent cyber-safety companion.
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setShowSidebarMobile(true)}
            className="lg:hidden px-2.5 py-1.5 rounded-[8px] border border-[var(--sp-border)] text-[12px] font-medium text-[var(--sp-text-secondary)] flex items-center gap-1.5 cursor-pointer"
          >
            <MessageSquare className="w-3.5 h-3.5" />
            <span>History</span>
          </button>
        </div>

        {/* Messages */}
        <div className="flex-1 overflow-y-auto px-4 sm:px-6 py-5 space-y-5">
          {messages.length === 0 ? (
            <div className="max-w-xl mx-auto text-center space-y-5 py-6">
              <div className="w-14 h-14 rounded-full bg-[var(--sp-brand-subtle)] text-[var(--sp-brand)] mx-auto flex items-center justify-center">
                <Sparkles className="w-7 h-7" aria-hidden="true" />
              </div>
              <div className="space-y-1.5">
                <h2 className="text-[20px] font-bold text-[var(--sp-text-primary)]">Hi, I’m CYRA</h2>
                <p className="text-[14px] text-[var(--sp-text-secondary)]">
                  Ask about a suspicious message, share a link or screenshot, learn how a scam works, or tell me if you already paid so I can guide immediate recovery steps.
                </p>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-left">
                {STARTER_PROMPTS.map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => sendMessage(p)}
                    className="p-3 rounded-[10px] border border-[var(--sp-border)] bg-[var(--sp-bg-app)] hover:border-[var(--sp-brand)] hover:bg-[var(--sp-brand-subtle)] text-[12.5px] text-[var(--sp-text-primary)] transition-colors cursor-pointer"
                  >
                    {p}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            messages.map((m) => (
              <div key={m.message_id} className={`flex ${m.role === 'user' ? 'justify-end' : 'justify-start'}`}>
                {m.role === 'user' ? (
                  <div className="max-w-[85%] sm:max-w-[70%] rounded-[14px] rounded-tr-[4px] bg-[var(--sp-brand)] text-white px-4 py-2.5 text-[13.5px] leading-relaxed whitespace-pre-wrap">
                    {m.content}
                  </div>
                ) : (
                  <div className="max-w-[95%] sm:max-w-[82%] space-y-3">
                    <div className="rounded-[14px] rounded-tl-[4px] bg-[var(--sp-bg-app)] border border-[var(--sp-border)] px-4 py-3.5 space-y-3">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-[12px] font-bold text-[var(--sp-brand)]">CYRA</span>
                        {m.meta.mode && (
                          <Badge variant={m.meta.mode === 'incident_response' ? 'critical' : m.meta.mode === 'investigate' ? 'warning' : 'brand'}>
                            {m.meta.mode.replace('_', ' ')}
                          </Badge>
                        )}
                        {m.meta.ai_powered === false && (
                          <span className="text-[11px] text-[var(--sp-text-muted)]">Rule engine fallback</span>
                        )}
                      </div>

                      <p className="text-[13.5px] text-[var(--sp-text-primary)] leading-relaxed whitespace-pre-wrap">
                        {m.content.replace(/\*\*/g, '')}
                      </p>

                      {m.meta.red_flags && m.meta.red_flags.length > 0 && (
                        <div className="pt-2 border-t border-[var(--sp-border)] space-y-1">
                          <div className="text-[11.5px] font-semibold text-[var(--sp-high-text)]">Red flags detected</div>
                          <ul className="space-y-1">
                            {m.meta.red_flags.map((rf, i) => (
                              <li key={i} className="text-[12.5px] text-[var(--sp-text-secondary)] flex items-start gap-2">
                                <ShieldAlert className="w-3.5 h-3.5 text-[var(--sp-high)] flex-shrink-0 mt-0.5" aria-hidden="true" />
                                <span>{rf}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {m.meta.recommended_actions && m.meta.recommended_actions.length > 0 && (
                        <div className="pt-2 border-t border-[var(--sp-border)] space-y-1">
                          <div className="text-[11.5px] font-semibold text-[var(--sp-low-text)]">Recommended next steps</div>
                          <ul className="space-y-1">
                            {m.meta.recommended_actions.map((act, i) => (
                              <li key={i} className="text-[12.5px] text-[var(--sp-text-secondary)] flex items-start gap-2">
                                <CheckCircle2 className="w-3.5 h-3.5 text-[var(--sp-low)] flex-shrink-0 mt-0.5" aria-hidden="true" />
                                <span>{act}</span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {m.meta.uncertainty_note && (
                        <p className="text-[11px] text-[var(--sp-text-muted)] pt-1">{m.meta.uncertainty_note}</p>
                      )}

                      <div className="flex flex-wrap items-center gap-2 pt-1">
                        {m.meta.can_save_case && (
                          <Button variant="outline" size="sm" onClick={() => handleSaveAsCase(m)} icon={<Bookmark className="w-3 h-3" />}>
                            Save as Case
                          </Button>
                        )}
                        {m.meta.mode === 'incident_response' && (
                          <Button variant="danger" size="sm" onClick={onOpenHelp} icon={<LifeBuoy className="w-3 h-3" />}>
                            Open Emergency Help (1930)
                          </Button>
                        )}
                        <Button variant="link" size="sm" onClick={onOpenCases}>
                          My Cases
                        </Button>
                      </div>
                    </div>

                    {m.meta.follow_up_questions && m.meta.follow_up_questions.length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {m.meta.follow_up_questions.map((fq) => (
                          <button
                            key={fq}
                            type="button"
                            onClick={() => sendMessage(fq)}
                            className="px-3 py-1 rounded-full text-[11.5px] bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] hover:border-[var(--sp-brand)] text-[var(--sp-text-secondary)] hover:text-[var(--sp-brand)] transition-colors cursor-pointer"
                          >
                            {fq}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            ))
          )}
          {sending && (
            <div className="text-[12.5px] text-[var(--sp-text-muted)] flex items-center gap-2">
              <Sparkles className="w-3.5 h-3.5 text-[var(--sp-brand)] animate-pulse" aria-hidden="true" />
              <span>CYRA is analyzing your message and checking safety rules…</span>
            </div>
          )}
          <div ref={bottomRef} />
        </div>

        {/* Context / Attachment pills + Composer */}
        <div className="p-3.5 border-t border-[var(--sp-border)] bg-[var(--sp-bg-app)] space-y-2.5">
          {(mediaContext || attachment) && (
            <div className="flex flex-wrap gap-2">
              {mediaContext && (
                <div className="inline-flex items-center gap-2 px-3 py-1.5 rounded-[8px] bg-[var(--sp-brand-subtle)] border border-[var(--sp-brand-border)] text-[12px] text-[var(--sp-brand)]">
                  <span className="truncate max-w-[260px]">About: {mediaContext.headline}</span>
                  <button type="button" onClick={() => setMediaContext(null)} className="cursor-pointer" aria-label="Remove context">
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}
              {attachment && (
                <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-[8px] bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] text-[12px] text-[var(--sp-text-primary)]">
                  {attachPreview && <img src={attachPreview} alt="" className="w-5 h-5 rounded object-cover" />}
                  <span className="truncate max-w-[200px]">{attachment.name}</span>
                  <button
                    type="button"
                    onClick={() => {
                      setAttachment(null);
                      setAttachPreview(null);
                      if (fileInputRef.current) fileInputRef.current.value = '';
                    }}
                    className="cursor-pointer text-[var(--sp-text-muted)]"
                    aria-label="Remove attachment"
                  >
                    <X className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}
            </div>
          )}

          <form
            onSubmit={(e) => {
              e.preventDefault();
              sendMessage();
            }}
            className="flex items-center gap-2"
          >
            <input
              ref={fileInputRef}
              type="file"
              accept="image/png,image/jpeg,image/webp,text/plain,.eml,.md,.csv"
              className="sr-only"
              onChange={handlePickFile}
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              aria-label="Attach screenshot or text file"
              title="Attach image or text file"
              className="w-10 h-10 rounded-[10px] bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] hover:border-[var(--sp-border-strong)] flex items-center justify-center text-[var(--sp-text-secondary)] cursor-pointer flex-shrink-0"
            >
              <Paperclip className="w-4 h-4" />
            </button>

            {speechSupported && (
              <button
                type="button"
                onClick={toggleVoice}
                aria-label={listening ? 'Stop voice input' : 'Start voice input'}
                title={listening ? 'Stop listening' : 'Voice input'}
                className={`w-10 h-10 rounded-[10px] border flex items-center justify-center cursor-pointer flex-shrink-0 ${
                  listening
                    ? 'bg-[var(--sp-high-bg)] border-[var(--sp-high)] text-[var(--sp-high)]'
                    : 'bg-[var(--sp-bg-surface)] border-[var(--sp-border)] text-[var(--sp-text-secondary)]'
                }`}
              >
                {listening ? <MicOff className="w-4 h-4" /> : <Mic className="w-4 h-4" />}
              </button>
            )}

            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask CYRA about a scam, link, UPI ID, or say if you already paid…"
              aria-label="Message CYRA"
              className="flex-1 h-10 px-3.5 rounded-[10px] bg-[var(--sp-bg-surface)] border border-[var(--sp-border)] focus:border-[var(--sp-brand)] text-[14px] text-[var(--sp-text-primary)] placeholder:text-[var(--sp-text-subtle)] outline-none"
            />

            <Button type="submit" variant="primary" size="md" loading={sending} icon={<Send className="w-4 h-4" />}>
              <span className="hidden sm:inline">Send</span>
            </Button>
          </form>
          <p className="text-[11px] text-[var(--sp-text-muted)] text-center">
            Never share OTPs, UPI PINs, passwords, or CVVs. Sensitive patterns are automatically redacted.
          </p>
        </div>
      </section>
    </motion.div>
  );
}
