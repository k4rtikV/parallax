const now = Date.now();

function message(id, sender, text, minutesAgo, attachment = null) {
  return {
    id,
    sender,
    text,
    attachment,
    createdAt: now - minutesAgo * 60_000,
    replyId: null,
    deleted: false,
  };
}

export const PREVIEW_MESSAGES = {
  'direct-radiant': [
    message('radiant-1', '_radiant', 'Hey, check this out.', 24),

    message('radiant-2', '_radiant', '', 23, {
      name: 'project-files.zip',
      size: 12_400_000,
    }),

    message('radiant-3', '_actvt', "Looks good. I'll check it out.", 20),

    message('radiant-4', '_radiant', 'That works for me.', 0),
  ],

  'direct-nova': [
    message('nova-1', '_nova', 'Here are the reference files.', 15),

    message('nova-2', '_nova', '', 12, {
      name: 'references.pdf',
      size: 2_480_000,
    }),
  ],

  'direct-spectre': [
    message('spectre-1', '_actvt', 'Talk to you later.', 65),

    message('spectre-2', '_spectre', 'See you later.', 60),
  ],

  'group-project': [
    message('project-1', '_radiant', 'Has everyone checked the latest changes?', 190),

    message('project-2', '_nova', 'Yes, the layout looks good.', 188),

    message('project-3', '_actvt', "Let's continue with the next milestone.", 185),

    message('project-4', '_orbit', 'Sounds good.', 180),
  ],

  'direct-orbit': [
    message('orbit-1', '_actvt', 'Sent you the details.', 1450),

    message('orbit-2', '_orbit', 'Thanks!', 1440),
  ],

  'direct-echo': [message('echo-1', '_echo', 'Let me know.', 2880)],

  'group-lounge': [message('lounge-1', '_nova', 'Welcome everyone.', 2880)],
};
