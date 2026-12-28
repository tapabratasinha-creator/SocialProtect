import React, { useState } from 'react';
import { Shield, Plus, Trash2, Send } from 'lucide-react';
import { motion } from 'framer-motion';
import { FamilyMember } from '../types';
import { PageHeader } from '../components/layout/PageHeader';
import { ContentPanel, CardHeader, CardTitle, CardDescription, CardContent } from '../components/ui/Card';
import { Button } from '../components/ui/Button';
import { Badge } from '../components/ui/Badge';
import { TextInput, Select, Label, HelperText } from '../components/ui/Input';
import { Checkbox } from '../components/ui/Controls';
import { Dialog } from '../components/ui/Dialog';
import { EmptyState } from '../components/sp/States';
import { apiClient } from '../services/api';
import { formatDateTime } from '../services/presentation';
import { useToast } from '../components/ui/Toast';

interface FamilyShieldScreenProps {
  familyMembers: FamilyMember[];
  backendOnline: boolean;
  onMemberAdded: (member: FamilyMember) => void;
  onMemberRemoved: (id: string) => void;
  onMemberReset: (id: string) => void;
}

export function FamilyShieldScreen({
  familyMembers,
  backendOnline,
  onMemberAdded,
  onMemberRemoved,
  onMemberReset,
}: FamilyShieldScreenProps) {
  const { notify } = useToast();
  const [addOpen, setAddOpen] = useState(false);
  const [sendingTest, setSendingTest] = useState(false);

  const [name, setName] = useState('');
  const [relation, setRelation] = useState('Parent');
  const [phone, setPhone] = useState('');
  const [threshold, setThreshold] = useState(80);
  const [consentChecked, setConsentChecked] = useState(false);

  const handleAdd = (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim() || !phone.trim() || !consentChecked) return;
    const added = apiClient.addFamilyMember({
      name: name.trim(),
      relation,
      phone: phone.trim(),
      status: 'PROTECTED',
      threshold,
    });
    onMemberAdded(added);
    setAddOpen(false);
    setName('');
    setPhone('');
    setConsentChecked(false);
    notify(`${added.name} added to your local Family Protection list.`, 'success');
  };

  const handleTestAlert = async () => {
    setSendingTest(true);
    try {
      const res = await apiClient.sendFamilyAlert({
        scan_id: 'SP-TEST-' + Math.random().toString(36).slice(2, 6).toUpperCase(),
        risk_score: 90,
        scam_type: 'Test alert — high-risk warning',
        platform: 'SocialProtect',
      });
      if (res.dispatched_via === 'aws_sns') {
        notify('Test alert published via AWS SNS.', 'success');
      } else if (res.dispatched_via === 'logged_locally') {
        notify('Backend logged the test alert locally (AWS SNS is not configured).', 'info');
      } else {
        notify('Simulated alert recorded in this browser only (backend offline).', 'info');
      }
      familyMembers.forEach((m) => onMemberReset(m.id)); // refresh from storage
    } finally {
      setSendingTest(false);
    }
  };

  return (
    <motion.div
      initial={{ opacity: 0, y: 6 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.16, ease: 'easeOut' }}
    >
      <PageHeader
        title="Family Protection"
        description="Manage trusted contacts you choose to notify when you run a high-risk scan."
        actions={
          <>
            {familyMembers.length > 0 && (
              <Button
                variant="outline"
                size="sm"
                loading={sendingTest}
                onClick={handleTestAlert}
                icon={<Send className="w-3.5 h-3.5" />}
              >
                Send test alert
              </Button>
            )}
            <Button variant="primary" size="sm" onClick={() => setAddOpen(true)} icon={<Plus className="w-3.5 h-3.5" />}>
              Add trusted contact
            </Button>
          </>
        }
      />

      <div className="space-y-6">
        {/* Privacy & visibility disclosure */}
        <ContentPanel className="p-5 bg-[var(--sp-bg-surface)]">
          <h2 className="text-[14px] font-semibold text-[var(--sp-text-primary)]">
            Who can see your information
          </h2>
          <p className="text-[13px] text-[var(--sp-text-secondary)] mt-1 leading-relaxed max-w-3xl">
            Trusted contacts saved here are stored only in this browser. Multi-user invitations and live SMS delivery require server-side authentication and AWS SNS configuration. When alerts are sent, only the scan ID, risk score, category, and platform are included — never full message text or screenshots.
          </p>
        </ContentPanel>

        {familyMembers.length === 0 ? (
          <EmptyState
            icon={<Shield className="w-5 h-5" strokeWidth={1.75} />}
            title="No trusted contacts added"
            description="Add a family member or trusted person you have consent to notify if you encounter a high-risk message or payment demand."
            actionLabel="Add trusted contact"
            onAction={() => setAddOpen(true)}
          />
        ) : (
          <ContentPanel className="overflow-hidden">
            <CardHeader>
              <CardTitle>Trusted contacts</CardTitle>
              <CardDescription>
                {backendOnline
                  ? 'Alerts are routed to the backend SNS handler when configured, or logged in local SQLite.'
                  : 'Currently running offline — contact changes and test alerts are saved locally in your browser.'}
              </CardDescription>
            </CardHeader>
            <ul className="divide-y divide-[var(--sp-border)]">
              {familyMembers.map((member) => (
                <li
                  key={member.id}
                  className="px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[14px] font-medium text-[var(--sp-text-primary)]">
                        {member.name}
                      </span>
                      <Badge variant="neutral">{member.relation}</Badge>
                      <Badge variant={member.status === 'ALERT_TRIGGERED' ? 'warning' : 'low'}>
                        {member.status === 'ALERT_TRIGGERED' ? 'Test/alert triggered' : 'Ready'}
                      </Badge>
                    </div>
                    <div className="text-[13px] text-[var(--sp-text-secondary)] mt-1 tabular-nums">
                      <span className="font-mono-meta text-[12px]">{member.phone}</span> · Notify at score ≥{' '}
                      {member.threshold}
                      {member.lastAlertTime ? ` · Last alert ${formatDateTime(member.lastAlertTime)}` : ''}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 flex-shrink-0">
                    {member.status === 'ALERT_TRIGGERED' && (
                      <Button variant="outline" size="sm" onClick={() => onMemberReset(member.id)}>
                        Reset status
                      </Button>
                    )}
                    <Button
                      variant="danger"
                      size="sm"
                      onClick={() => {
                        onMemberRemoved(member.id);
                        notify(`${member.name} removed.`, 'info');
                      }}
                      icon={<Trash2 className="w-3.5 h-3.5" />}
                    >
                      Remove
                    </Button>
                  </div>
                </li>
              ))}
            </ul>
          </ContentPanel>
        )}
      </div>

      <Dialog
        open={addOpen}
        onClose={() => setAddOpen(false)}
        title="Add trusted contact"
        description="Save a family member’s contact details and choose the risk threshold for optional alert notifications."
        maxWidth="sm"
      >
        <form onSubmit={handleAdd} className="space-y-4">
          <div>
            <Label htmlFor="fam-name">Name</Label>
            <TextInput
              id="fam-name"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Full name"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <Label htmlFor="fam-relation">Relationship</Label>
              <Select id="fam-relation" value={relation} onChange={(e) => setRelation(e.target.value)}>
                <option value="Parent">Parent</option>
                <option value="Grandparent">Grandparent</option>
                <option value="Partner">Partner</option>
                <option value="Sibling">Sibling</option>
                <option value="Trusted friend">Trusted friend</option>
              </Select>
            </div>
            <div>
              <Label htmlFor="fam-threshold">Alert threshold</Label>
              <Select
                id="fam-threshold"
                value={threshold}
                onChange={(e) => setThreshold(Number(e.target.value))}
              >
                <option value={60}>Score ≥ 60</option>
                <option value={80}>Score ≥ 80</option>
                <option value={90}>Score ≥ 90</option>
              </Select>
            </div>
          </div>

          <div>
            <Label htmlFor="fam-phone">Phone number</Label>
            <TextInput
              id="fam-phone"
              type="tel"
              required
              value={phone}
              onChange={(e) => setPhone(e.target.value)}
              placeholder="+91 98000 00000"
              className="font-mono-meta text-[13px]"
            />
            <HelperText>Stored locally in this browser unless server delivery is configured.</HelperText>
          </div>

          <Checkbox
            id="fam-consent"
            checked={consentChecked}
            onChange={(e) => setConsentChecked(e.target.checked)}
            label="I have this person’s permission to save their contact details for safety alerts."
          />

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="outline" size="sm" onClick={() => setAddOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" variant="primary" size="sm" disabled={!consentChecked}>
              Save contact
            </Button>
          </div>
        </form>
      </Dialog>
    </motion.div>
  );
}
