import { createClient } from 'npm:@supabase/supabase-js@^2';
import { corsHeaders } from 'npm:@supabase/supabase-js@^2/cors';

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders, 'Content-Type': 'application/json' },
  });
}

function getSecretKey(): string {
  const raw = Deno.env.get('SUPABASE_SECRET_KEYS');
  if (raw) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed?.default) return parsed.default;
      const first = Object.values(parsed)[0];
      if (typeof first === 'string' && first) return first;
    } catch {
      // fall through
    }
  }
  return Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '';
}

function getEmailProviderConfig() {
  const resendKey = Deno.env.get('RESEND_API_KEY') ?? '';
  const resendFrom = Deno.env.get('RESEND_FROM_EMAIL') ?? Deno.env.get('SMTP_FROM_EMAIL') ?? '';
  const smtpHost = Deno.env.get('SMTP_HOST') ?? '';
  const smtpPort = Number(Deno.env.get('SMTP_PORT') ?? '587');
  const smtpUser = Deno.env.get('SMTP_USERNAME') ?? Deno.env.get('SMTP_USER') ?? '';
  const smtpPass = Deno.env.get('SMTP_PASSWORD') ?? Deno.env.get('SMTP_PASS') ?? '';
  const smtpFrom = Deno.env.get('SMTP_FROM_EMAIL') ?? smtpUser;

  if (resendKey) {
    return {
      configured: true,
      provider: 'resend' as const,
      fromEmail: resendFrom || 'onboarding@resend.dev',
      resendKey,
    };
  }

  if (smtpHost && smtpUser && smtpPass && smtpFrom) {
    return {
      configured: true,
      provider: 'smtp' as const,
      fromEmail: smtpFrom,
      smtpHost,
      smtpPort,
      smtpUser,
      smtpPass,
      smtpSecure: Deno.env.get('SMTP_SECURE') === 'true' || smtpPort === 465,
    };
  }

  return {
    configured: false,
    provider: null,
    fromEmail: null,
    missing: [
      'RESEND_API_KEY (and RESEND_FROM_EMAIL)',
      'OR SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, SMTP_FROM_EMAIL',
    ],
  };
}

Deno.serve(async (req: Request) => {
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders });
  }

  try {
    const supabaseUrl = Deno.env.get('SUPABASE_URL') ?? '';
    const secretKey = getSecretKey();
    if (!supabaseUrl || !secretKey) {
      return jsonResponse({ ok: false, error: 'Missing Supabase server environment configuration' }, 500);
    }

    const authHeader = req.headers.get('Authorization') ?? '';
    if (!authHeader.startsWith('Bearer ')) {
      return jsonResponse({ ok: false, error: 'Missing user authorization token' }, 401);
    }
    const jwt = authHeader.slice(7).trim();

    const supabaseAdmin = createClient(supabaseUrl, secretKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });

    const { data: userData, error: userErr } = await supabaseAdmin.auth.getUser(jwt);
    if (userErr || !userData?.user) {
      return jsonResponse({ ok: false, error: 'Invalid or expired user session' }, 401);
    }
    const caller = userData.user;

    const { data: callerProfile, error: profErr } = await supabaseAdmin
      .from('profiles')
      .select('*')
      .eq('id', caller.id)
      .single();

    if (profErr || !callerProfile || !callerProfile.is_active) {
      return jsonResponse({ ok: false, error: 'Active staff profile not found' }, 403);
    }

    const body = await req.json().catch(() => ({}));
    const action = String(body?.action ?? '');

    if (action === 'email_status') {
      const cfg = getEmailProviderConfig();
      return jsonResponse({
        ok: true,
        configured: cfg.configured,
        provider: cfg.provider,
        from_email: cfg.fromEmail,
        missing: cfg.configured ? [] : cfg.missing,
      });
    }

    if (action === 'staff_create') {
      if (!['admin', 'owner'].includes(callerProfile.role)) {
        return jsonResponse({ ok: false, error: 'Forbidden: only Admin or Owner can create staff accounts' }, 403);
      }
      const email = String(body.email ?? '').trim().toLowerCase();
      const password = String(body.password ?? '');
      const fullName = String(body.full_name ?? '').trim();
      const phone = String(body.phone ?? '').trim();
      const targetRole = String(body.role ?? 'cashier').trim();

      if (!email || !password || password.length < 8 || !fullName) {
        return jsonResponse({ ok: false, error: 'Valid email, full name, and password (min 8 chars) are required' }, 400);
      }
      if (!['admin', 'owner', 'cashier'].includes(targetRole)) {
        return jsonResponse({ ok: false, error: 'Invalid role' }, 400);
      }
      if (callerProfile.role === 'owner' && targetRole !== 'cashier') {
        return jsonResponse({ ok: false, error: 'Owners may only create Cashier accounts' }, 403);
      }

      const { data: created, error: createErr } = await supabaseAdmin.auth.admin.createUser({
        email,
        password,
        email_confirm: true,
        app_metadata: { role: targetRole },
        user_metadata: { full_name: fullName },
      });

      if (createErr || !created?.user) {
        return jsonResponse({ ok: false, error: createErr?.message ?? 'Failed to create auth user' }, 400);
      }

      const canManageProducts = targetRole !== 'cashier' ? true : Boolean(body.can_manage_products);
      const canViewRx = targetRole !== 'cashier' ? true : Boolean(body.can_view_prescriptions);
      const canVoidRefund = targetRole !== 'cashier' ? true : Boolean(body.can_void_refund);

      const { data: profile, error: insertErr } = await supabaseAdmin
        .from('profiles')
        .insert({
          id: created.user.id,
          email,
          full_name: fullName,
          phone,
          role: targetRole,
          is_active: true,
          can_manage_products: canManageProducts,
          can_view_prescriptions: canViewRx,
          can_void_refund: canVoidRefund,
          created_by: caller.id,
        })
        .select('*')
        .single();

      if (insertErr) {
        await supabaseAdmin.auth.admin.deleteUser(created.user.id);
        return jsonResponse({ ok: false, error: insertErr.message }, 400);
      }

      await supabaseAdmin.from('audit_logs').insert({
        user_id: caller.id,
        user_email: callerProfile.email,
        user_role: callerProfile.role,
        activity_type: 'staff_created',
        entity_type: 'profile',
        record_id: created.user.id,
        description: `Created ${targetRole} account for ${fullName} (${email})`,
        severity: 'security',
      });
      await supabaseAdmin.from('staff_activity').insert({
        user_id: caller.id,
        user_email: callerProfile.email,
        user_role: callerProfile.role,
        activity_type: 'staff_created',
        record_id: created.user.id,
        action_description: `Created ${targetRole}: ${email}`,
        portal: callerProfile.role,
      });

      return jsonResponse({ ok: true, profile });
    }

    if (action === 'staff_update') {
      if (!['admin', 'owner'].includes(callerProfile.role)) {
        return jsonResponse({ ok: false, error: 'Forbidden' }, 403);
      }
      const targetId = String(body.user_id ?? '');
      if (!targetId) return jsonResponse({ ok: false, error: 'user_id required' }, 400);

      const { data: target, error: tErr } = await supabaseAdmin
        .from('profiles')
        .select('*')
        .eq('id', targetId)
        .single();
      if (tErr || !target) return jsonResponse({ ok: false, error: 'Staff profile not found' }, 404);

      if (callerProfile.role === 'owner' && target.role !== 'cashier') {
        return jsonResponse({ ok: false, error: 'Owners can only manage Cashier accounts' }, 403);
      }
      if (targetId === caller.id && body.is_active === false) {
        return jsonResponse({ ok: false, error: 'You cannot deactivate your own account' }, 400);
      }

      const nextRole = callerProfile.role === 'admin' && body.role && ['admin', 'owner', 'cashier'].includes(body.role)
        ? String(body.role)
        : target.role;

      const patch: Record<string, unknown> = {
        role: nextRole,
        full_name: body.full_name !== undefined ? String(body.full_name).trim() : target.full_name,
        phone: body.phone !== undefined ? String(body.phone).trim() : target.phone,
        is_active: body.is_active !== undefined ? Boolean(body.is_active) : target.is_active,
        can_manage_products: body.can_manage_products !== undefined ? Boolean(body.can_manage_products) : target.can_manage_products,
        can_view_prescriptions: body.can_view_prescriptions !== undefined ? Boolean(body.can_view_prescriptions) : target.can_view_prescriptions,
        can_void_refund: body.can_void_refund !== undefined ? Boolean(body.can_void_refund) : target.can_void_refund,
      };

      const authUpdate: Record<string, unknown> = {
        app_metadata: { role: nextRole },
        ban_duration: patch.is_active ? 'none' : '876000h',
      };
      if (body.new_password && String(body.new_password).length >= 8) {
        authUpdate.password = String(body.new_password);
      }

      const { error: authErr } = await supabaseAdmin.auth.admin.updateUserById(targetId, authUpdate);
      if (authErr) return jsonResponse({ ok: false, error: authErr.message }, 400);

      const { data: updated, error: upErr } = await supabaseAdmin
        .from('profiles')
        .update(patch)
        .eq('id', targetId)
        .select('*')
        .single();
      if (upErr) return jsonResponse({ ok: false, error: upErr.message }, 400);

      await supabaseAdmin.from('audit_logs').insert({
        user_id: caller.id,
        user_email: callerProfile.email,
        user_role: callerProfile.role,
        activity_type: 'staff_updated',
        entity_type: 'profile',
        record_id: targetId,
        description: `Updated staff account ${target.email} (role: ${nextRole}, active: ${patch.is_active})`,
        severity: 'security',
      });

      return jsonResponse({ ok: true, profile: updated });
    }

    if (action === 'send_email') {
      if (!['admin', 'owner'].includes(callerProfile.role)) {
        return jsonResponse({ ok: false, error: 'Forbidden: Owner or Admin role required to send automated emails' }, 403);
      }

      const toList: string[] = Array.isArray(body.to)
        ? body.to.map((s: unknown) => String(s).trim()).filter(Boolean)
        : [String(body.to ?? '').trim()].filter(Boolean);
      const bccList: string[] = Array.isArray(body.bcc)
        ? body.bcc.map((s: unknown) => String(s).trim()).filter(Boolean)
        : [];
      const subject = String(body.subject ?? '').trim();
      const html = String(body.html ?? '');
      const text = String(body.text ?? '');
      const customerId = body.customer_id ? String(body.customer_id) : null;
      const customerName = String(body.customer_name ?? '');
      const templateId = body.template_id ? String(body.template_id) : null;
      const templateTitle = String(body.template_title ?? '');
      const attachmentFilename = body.attachment_filename ? String(body.attachment_filename) : '';
      const attachmentBase64 = body.attachment_base64 ? String(body.attachment_base64) : '';

      if ((!toList.length && !bccList.length) || !subject || (!html && !text)) {
        return jsonResponse({ ok: false, error: 'Recipient email, subject, and message body are required' }, 400);
      }

      const cfg = getEmailProviderConfig();
      const contactLabel = [...toList, ...bccList.map((b) => `bcc:${b}`)].join(', ');

      if (!cfg.configured) {
        await supabaseAdmin.from('message_logs').insert({
          customer_id: customerId,
          customer_name: customerName,
          recipient_contact: contactLabel,
          template_id: templateId,
          template_title: templateTitle,
          channel: 'email',
          subject,
          message_content: text || html,
          handoff_status: 'not_configured',
          delivery_status: 'not_configured',
          error_message: 'Server email provider not configured (missing RESEND_API_KEY or SMTP secrets)',
          sent_by: caller.id,
          sent_by_name: callerProfile.full_name,
        });
        await supabaseAdmin.from('audit_logs').insert({
          user_id: caller.id,
          user_email: callerProfile.email,
          user_role: callerProfile.role,
          activity_type: 'email_not_configured',
          entity_type: 'message',
          record_id: customerId ?? '',
          description: `Email send attempted for ${contactLabel}, but server SMTP/Resend secrets are not configured`,
          severity: 'warning',
        });
        return jsonResponse({
          ok: false,
          configured: false,
          status: 'not_configured',
          missing: cfg.missing,
          message: 'Server email relay is not configured. Configure RESEND_API_KEY or SMTP secrets in Supabase Edge Functions, or use the manual email client handoff.',
        });
      }

      let providerId = '';
      let sendError = '';

      if (cfg.provider === 'resend') {
        const resendPayload: Record<string, unknown> = {
          from: cfg.fromEmail,
          to: toList.length ? toList : [cfg.fromEmail],
          bcc: bccList.length ? bccList : undefined,
          subject,
          html: html || undefined,
          text: text || undefined,
        };
        if (attachmentFilename && attachmentBase64) {
          resendPayload.attachments = [{ filename: attachmentFilename, content: attachmentBase64 }];
        }
        const res = await fetch('https://api.resend.com/emails', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${cfg.resendKey}`,
          },
          body: JSON.stringify(resendPayload),
        });
        const data = await res.json().catch(() => ({}));
        if (res.ok && data?.id) {
          providerId = String(data.id);
        } else {
          sendError = data?.message || data?.error || `Resend HTTP ${res.status}`;
        }
      } else if (cfg.provider === 'smtp') {
        try {
          const nodemailer = await import('npm:nodemailer@6');
          const transporter = nodemailer.default.createTransport({
            host: cfg.smtpHost,
            port: cfg.smtpPort,
            secure: cfg.smtpSecure,
            auth: { user: cfg.smtpUser, pass: cfg.smtpPass },
          });
          const info = await transporter.sendMail({
            from: cfg.fromEmail,
            to: toList.join(', ') || undefined,
            bcc: bccList.join(', ') || undefined,
            subject,
            text: text || undefined,
            html: html || undefined,
            attachments: attachmentFilename && attachmentBase64
              ? [{ filename: attachmentFilename, content: attachmentBase64, encoding: 'base64' }]
              : undefined,
          });
          providerId = String(info?.messageId ?? 'smtp-accepted');
        } catch (err) {
          sendError = err instanceof Error ? err.message : String(err);
        }
      }

      const accepted = !sendError;
      await supabaseAdmin.from('message_logs').insert({
        customer_id: customerId,
        customer_name: customerName,
        recipient_contact: contactLabel,
        template_id: templateId,
        template_title: templateTitle,
        channel: 'email',
        subject,
        message_content: text || html,
        handoff_status: accepted ? 'accepted' : 'failed',
        delivery_status: accepted ? 'accepted' : 'failed',
        provider_message_id: providerId,
        error_message: sendError,
        sent_by: caller.id,
        sent_by_name: callerProfile.full_name,
      });

      await supabaseAdmin.from('audit_logs').insert({
        user_id: caller.id,
        user_email: callerProfile.email,
        user_role: callerProfile.role,
        activity_type: accepted ? 'email_accepted' : 'email_failed',
        entity_type: 'message',
        record_id: customerId ?? '',
        description: accepted
          ? `Email accepted by ${cfg.provider} for ${contactLabel} (ID: ${providerId})`
          : `Email delivery failed for ${contactLabel}: ${sendError}`,
        severity: accepted ? 'info' : 'error',
      });

      return jsonResponse({
        ok: accepted,
        configured: true,
        provider: cfg.provider,
        status: accepted ? 'accepted' : 'failed',
        provider_message_id: providerId,
        error: sendError || null,
      }, accepted ? 200 : 502);
    }

    return jsonResponse({ ok: false, error: `Unknown action: ${action}` }, 400);
  } catch (err) {
    return jsonResponse({ ok: false, error: err instanceof Error ? err.message : String(err) }, 500);
  }
});
