-- 1. Create Enums
CREATE TYPE user_role AS ENUM ('HOD', 'FACULTY', 'SKILL_COORDINATOR', 'STUDENT');
CREATE TYPE attendance_status AS ENUM ('Present', 'Absent', 'OD', 'Common Room', 'Others');
CREATE TYPE assessment_type AS ENUM ('worksheet', 'assignment', 'test');

-- 2. Create Profiles Table (extends auth.users)
CREATE TABLE public.profiles (
  id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  role user_role NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now())
);

-- Enable RLS on profiles
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

-- 3. Create Students Table (extends profiles)
CREATE TABLE public.students (
  id UUID PRIMARY KEY REFERENCES public.profiles(id) ON DELETE CASCADE,
  roll_no TEXT NOT NULL UNIQUE,
  register_no TEXT NOT NULL UNIQUE,
  section TEXT NOT NULL,
  batch TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now())
);

-- Enable RLS on students
ALTER TABLE public.students ENABLE ROW LEVEL SECURITY;

-- 4. Create Academic Attendance Table
CREATE TABLE public.academic_attendance (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  student_id UUID NOT NULL REFERENCES public.students(id) ON DELETE CASCADE,
  date DATE NOT NULL,
  status attendance_status NOT NULL,
  reason TEXT, -- Mandatory if status is 'Others'
  marked_by UUID NOT NULL REFERENCES public.profiles(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now()),
  UNIQUE(student_id, date)
);

-- Enable RLS on academic_attendance
ALTER TABLE public.academic_attendance ENABLE ROW LEVEL SECURITY;

-- 5. Create Skill Tracks Table
CREATE TABLE public.skill_tracks (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL UNIQUE, -- 'Full Stack', 'AI/ML', 'Cyber Security'
  description TEXT,
  syllabus TEXT, -- Text description or URL
  created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now())
);

-- Enable RLS on skill_tracks
ALTER TABLE public.skill_tracks ENABLE ROW LEVEL SECURITY;

-- 6. Create Skill Enrollments Table
CREATE TABLE public.skill_enrollments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  student_id UUID NOT NULL REFERENCES public.students(id) ON DELETE CASCADE,
  track_id UUID NOT NULL REFERENCES public.skill_tracks(id) ON DELETE CASCADE,
  enrolled_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now()),
  UNIQUE(student_id, track_id)
);

-- Enable RLS on skill_enrollments
ALTER TABLE public.skill_enrollments ENABLE ROW LEVEL SECURITY;

-- 7. Create Skill Attendance Table
CREATE TABLE public.skill_attendance (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  student_id UUID NOT NULL REFERENCES public.students(id) ON DELETE CASCADE,
  track_id UUID NOT NULL REFERENCES public.skill_tracks(id) ON DELETE CASCADE,
  date DATE NOT NULL,
  status attendance_status NOT NULL,
  reason TEXT, -- Mandatory if status is 'Others'
  marked_by UUID NOT NULL REFERENCES public.profiles(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now()),
  UNIQUE(student_id, track_id, date)
);

-- Enable RLS on skill_attendance
ALTER TABLE public.skill_attendance ENABLE ROW LEVEL SECURITY;

-- 8. Create Skill Assessments Table
CREATE TABLE public.skill_assessments (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  student_id UUID NOT NULL REFERENCES public.students(id) ON DELETE CASCADE,
  track_id UUID NOT NULL REFERENCES public.skill_tracks(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  type assessment_type NOT NULL,
  score NUMERIC NOT NULL,
  max_score NUMERIC NOT NULL DEFAULT 100,
  remarks TEXT,
  graded_by UUID NOT NULL REFERENCES public.profiles(id),
  graded_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now())
);

-- Enable RLS on skill_assessments
ALTER TABLE public.skill_assessments ENABLE ROW LEVEL SECURITY;

-- 9. Create Skill Materials Table
CREATE TABLE public.skill_materials (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  track_id UUID NOT NULL REFERENCES public.skill_tracks(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  file_path TEXT NOT NULL,
  type TEXT NOT NULL, -- 'syllabus', 'worksheet', 'timetable'
  uploaded_by UUID NOT NULL REFERENCES public.profiles(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc'::text, now())
);

-- Enable RLS on skill_materials
ALTER TABLE public.skill_materials ENABLE ROW LEVEL SECURITY;



-- ====================
-- RLS POLICIES
-- ====================

-- Helper to check if active user is HOD
-- We check both user_metadata in JWT (fast) and fallback to database profiles (secure)
CREATE OR REPLACE FUNCTION public.is_hod()
RETURNS BOOLEAN AS $$
BEGIN
  RETURN (
    coalesce(auth.jwt() -> 'user_metadata' ->> 'role', '') = 'HOD'
    OR EXISTS (
      SELECT 1 FROM public.profiles 
      WHERE id = auth.uid() AND role = 'HOD'
    )
  );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Helper to check if active user is Faculty
CREATE OR REPLACE FUNCTION public.is_faculty()
RETURNS BOOLEAN AS $$
BEGIN
  RETURN (
    coalesce(auth.jwt() -> 'user_metadata' ->> 'role', '') = 'FACULTY'
    OR EXISTS (
      SELECT 1 FROM public.profiles 
      WHERE id = auth.uid() AND role = 'FACULTY'
    )
  );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Helper to check if active user is Skill Coordinator
CREATE OR REPLACE FUNCTION public.is_skill_coordinator()
RETURNS BOOLEAN AS $$
BEGIN
  RETURN (
    coalesce(auth.jwt() -> 'user_metadata' ->> 'role', '') = 'SKILL_COORDINATOR'
    OR EXISTS (
      SELECT 1 FROM public.profiles 
      WHERE id = auth.uid() AND role = 'SKILL_COORDINATOR'
    )
  );
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;


-- 1. Profiles Policies
CREATE POLICY "Profiles read by authenticated users" ON public.profiles
  FOR SELECT TO authenticated USING (true);

CREATE POLICY "Profiles managed by HOD" ON public.profiles
  FOR ALL TO authenticated USING (public.is_hod()) WITH CHECK (public.is_hod());


-- 2. Students Policies
CREATE POLICY "Students read by authenticated users" ON public.students
  FOR SELECT TO authenticated USING (true);

CREATE POLICY "Students managed by HOD or Faculty or Skill Coordinator" ON public.students
  FOR ALL TO authenticated 
  USING (public.is_hod() OR public.is_faculty() OR public.is_skill_coordinator()) 
  WITH CHECK (public.is_hod() OR public.is_faculty() OR public.is_skill_coordinator());


-- 3. Academic Attendance Policies
CREATE POLICY "Academic attendance read by HOD, Faculty, or owner student" ON public.academic_attendance
  FOR SELECT TO authenticated 
  USING (public.is_hod() OR public.is_faculty() OR student_id = auth.uid());

CREATE POLICY "Academic attendance managed by HOD or Faculty" ON public.academic_attendance
  FOR ALL TO authenticated 
  USING (public.is_hod() OR public.is_faculty())
  WITH CHECK (public.is_hod() OR public.is_faculty());


-- 4. Skill Tracks Policies
CREATE POLICY "Skill tracks read by authenticated users" ON public.skill_tracks
  FOR SELECT TO authenticated USING (true);

CREATE POLICY "Skill tracks managed by HOD or Skill Coordinator" ON public.skill_tracks
  FOR ALL TO authenticated 
  USING (public.is_hod() OR public.is_skill_coordinator())
  WITH CHECK (public.is_hod() OR public.is_skill_coordinator());


-- 5. Skill Enrollments Policies
CREATE POLICY "Skill enrollments read by authenticated users" ON public.skill_enrollments
  FOR SELECT TO authenticated USING (true);

CREATE POLICY "Skill enrollments managed by HOD or Skill Coordinator" ON public.skill_enrollments
  FOR ALL TO authenticated 
  USING (public.is_hod() OR public.is_skill_coordinator())
  WITH CHECK (public.is_hod() OR public.is_skill_coordinator());


-- 6. Skill Attendance Policies
CREATE POLICY "Skill attendance read by HOD, Skill Coordinator, or owner student" ON public.skill_attendance
  FOR SELECT TO authenticated 
  USING (public.is_hod() OR public.is_skill_coordinator() OR student_id = auth.uid());

CREATE POLICY "Skill attendance managed by HOD or Skill Coordinator" ON public.skill_attendance
  FOR ALL TO authenticated 
  USING (public.is_hod() OR public.is_skill_coordinator())
  WITH CHECK (public.is_hod() OR public.is_skill_coordinator());


-- 7. Skill Assessments Policies
CREATE POLICY "Skill assessments read by HOD, Skill Coordinator, or owner student" ON public.skill_assessments
  FOR SELECT TO authenticated 
  USING (public.is_hod() OR public.is_skill_coordinator() OR student_id = auth.uid());

CREATE POLICY "Skill assessments managed by HOD or Skill Coordinator" ON public.skill_assessments
  FOR ALL TO authenticated 
  USING (public.is_hod() OR public.is_skill_coordinator())
  WITH CHECK (public.is_hod() OR public.is_skill_coordinator());

-- 8. Skill Materials Policies
CREATE POLICY "Skill materials read by authenticated users" ON public.skill_materials
  FOR SELECT TO authenticated USING (true);

CREATE POLICY "Skill materials managed by HOD or Skill Coordinator" ON public.skill_materials
  FOR ALL TO authenticated 
  USING (public.is_hod() OR public.is_skill_coordinator())
  WITH CHECK (public.is_hod() OR public.is_skill_coordinator());



-- ====================
-- AUTOMATED TRIGGERS
-- ====================

-- Function to handle new auth user creation and auto-create profile & student record
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER AS $$
DECLARE
  v_role user_role;
  v_name TEXT;
BEGIN
  v_role := (COALESCE(new.raw_user_meta_data->>'role', 'STUDENT'))::user_role;
  v_name := COALESCE(new.raw_user_meta_data->>'name', split_part(new.email, '@', 1));
  
  -- Insert into public.profiles
  INSERT INTO public.profiles (id, name, email, role)
  VALUES (
    new.id,
    v_name,
    new.email,
    v_role
  );
  
  -- If user is student, insert into public.students
  IF v_role = 'STUDENT' THEN
    INSERT INTO public.students (id, roll_no, register_no, section, batch)
    VALUES (
      new.id,
      COALESCE(new.raw_user_meta_data->>'roll_no', 'TEMP_' || md5(random()::text)),
      COALESCE(new.raw_user_meta_data->>'register_no', 'TEMP_' || md5(random()::text)),
      COALESCE(new.raw_user_meta_data->>'section', 'A'),
      COALESCE(new.raw_user_meta_data->>'batch', EXTRACT(YEAR FROM now())::text)
    );
  END IF;

  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Trigger on auth.users
CREATE OR REPLACE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

-- Seed Skill Tracks
INSERT INTO public.skill_tracks (name, description, syllabus)
VALUES 
  ('Full Stack Development', 'Comprehensive training on React, Next.js, Node.js, and database systems.', 'Module 1: React Fundamentals\nModule 2: Next.js App Router\nModule 3: Server Side DB Integration\nModule 4: Deployments & Cloud Scaling'),
  ('AI & Machine Learning', 'Deep dive into Python, Pandas, Scikit-Learn, Neural Networks, and Generative AI.', 'Module 1: Mathematical Foundations\nModule 2: Supervised & Unsupervised Learning\nModule 3: Deep Learning & PyTorch\nModule 4: Large Language Models'),
  ('Cyber Security', 'Practical workshops on networking, penetration testing, threat hunting, and security auditing.', 'Module 1: Network Protocols & Security\nModule 2: Penetration Testing Basics\nModule 3: Cryptography & IAM\nModule 4: Security Incident Response')
ON CONFLICT (name) DO NOTHING;

