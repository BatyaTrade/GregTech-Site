-- ============================================================
-- RLS для форума: Игрок, Модератор, Администратор
-- Выполни в Supabase: SQL Editor → New query → вставь и Run
-- ============================================================

-- Вспомогательная функция: роль текущего пользователя (для RLS)
CREATE OR REPLACE FUNCTION public.current_user_role()
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT role FROM public.profiles WHERE (user_id::uuid) = auth.uid() LIMIT 1;
$$;

-- Включить RLS на таблицах (если ещё не включён)
ALTER TABLE IF EXISTS public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS public.posts ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS public.replies ENABLE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS public.post_likes ENABLE ROW LEVEL SECURITY;

-- ===================== PROFILES =====================
-- Читать все профили (список, карточки)
DROP POLICY IF EXISTS "profiles_select" ON public.profiles;
CREATE POLICY "profiles_select" ON public.profiles
  FOR SELECT USING (true);

-- Создавать только свой профиль (user_id = текущий пользователь)
DROP POLICY IF EXISTS "profiles_insert_own" ON public.profiles;
CREATE POLICY "profiles_insert_own" ON public.profiles
  FOR INSERT WITH CHECK ((user_id::uuid) = auth.uid());

-- Обновлять: свой профиль (статус, био) ИЛИ ты админ (можешь менять роли)
DROP POLICY IF EXISTS "profiles_update_own_or_admin" ON public.profiles;
CREATE POLICY "profiles_update_own_or_admin" ON public.profiles
  FOR UPDATE USING (
    (user_id::uuid) = auth.uid()
    OR public.current_user_role() = 'admin'
  );

-- ===================== POSTS =====================
-- Читать все посты
DROP POLICY IF EXISTS "posts_select" ON public.posts;
CREATE POLICY "posts_select" ON public.posts
  FOR SELECT USING (true);

-- Создавать посты только авторизованным
DROP POLICY IF EXISTS "posts_insert_auth" ON public.posts;
CREATE POLICY "posts_insert_auth" ON public.posts
  FOR INSERT WITH CHECK ((author_id::uuid) = auth.uid());

-- Обновлять: автор (свой пост) или модератор/админ (закрепление и т.д.)
DROP POLICY IF EXISTS "posts_update_own_or_mod" ON public.posts;
CREATE POLICY "posts_update_own_or_mod" ON public.posts
  FOR UPDATE USING (
    (author_id::uuid) = auth.uid()
    OR public.current_user_role() IN ('admin', 'moderator')
  );

-- Удалять: автор или модератор/админ
DROP POLICY IF EXISTS "posts_delete_own_or_mod" ON public.posts;
CREATE POLICY "posts_delete_own_or_mod" ON public.posts
  FOR DELETE USING (
    (author_id::uuid) = auth.uid()
    OR public.current_user_role() IN ('admin', 'moderator')
  );

-- ===================== REPLIES =====================
DROP POLICY IF EXISTS "replies_select" ON public.replies;
CREATE POLICY "replies_select" ON public.replies
  FOR SELECT USING (true);

DROP POLICY IF EXISTS "replies_insert_auth" ON public.replies;
CREATE POLICY "replies_insert_auth" ON public.replies
  FOR INSERT WITH CHECK ((author_id::uuid) = auth.uid());

DROP POLICY IF EXISTS "replies_delete_own_or_mod" ON public.replies;
CREATE POLICY "replies_delete_own_or_mod" ON public.replies
  FOR DELETE USING (
    (author_id::uuid) = auth.uid()
    OR public.current_user_role() IN ('admin', 'moderator')
  );

-- ===================== POST_LIKES =====================
DROP POLICY IF EXISTS "post_likes_select" ON public.post_likes;
CREATE POLICY "post_likes_select" ON public.post_likes
  FOR SELECT USING (true);

DROP POLICY IF EXISTS "post_likes_insert_own" ON public.post_likes;
CREATE POLICY "post_likes_insert_own" ON public.post_likes
  FOR INSERT WITH CHECK ((user_id::uuid) = auth.uid());

DROP POLICY IF EXISTS "post_likes_delete_own" ON public.post_likes;
CREATE POLICY "post_likes_delete_own" ON public.post_likes
  FOR DELETE USING ((user_id::uuid) = auth.uid());
