import { Lesson } from '../schema/lesson';

// Every lesson JSON is validated at load time; a lesson that fails the schema is reported, not shown.
const files = import.meta.glob('./**/*.json', { eager: true, import: 'default' });
const ORDER = ['kerb-as', 'kerb-tgs', 'kerb-ap-smb', 'dc-replication', 'asrep-roast', 'kerberoast'];

export const lessonErrors: string[] = [];
export const lessons: Lesson[] = Object.entries(files)
  .flatMap(([path, data]) => {
    const r = Lesson.safeParse(data);
    if (!r.success) { lessonErrors.push(`${path}: ${r.error.issues[0]?.path.join('.')} ${r.error.issues[0]?.message}`); return []; }
    return [r.data];
  })
  .sort((a, b) => ORDER.indexOf(a.id) - ORDER.indexOf(b.id));

export const CATEGORIES = [
  { id: 'windows-domain', label: 'Windows Domain', short: 'KERBEROS' },
] as const;
