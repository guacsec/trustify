DROP TRIGGER IF EXISTS invalidate_purl_ordered_range_bounds ON public.version_range;
DROP TRIGGER IF EXISTS invalidate_purl_ordered_range ON public.purl_status;
DROP FUNCTION IF EXISTS public.invalidate_purl_ordered_range_bounds();
DROP FUNCTION IF EXISTS public.invalidate_purl_ordered_range();
DROP TABLE IF EXISTS public.purl_ordered_range;
