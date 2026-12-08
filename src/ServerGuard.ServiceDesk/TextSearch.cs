using System.Globalization;
using System.Text;

namespace ServerGuard.ServiceDesk;

/// <summary>
/// Search over short Arabic and English texts (pure: unit-tested). Arabic letters that are written several ways are made the
/// same (أ إ آ → ا, ى → ي, ة → ه, ؤ → و, ئ → ي), diacritics and tatweel are dropped, and a leading "ال" / "وال" / "بال" is removed so
/// "الطابعة" finds "طابعه". Common words are ignored.
/// </summary>
public static class TextSearch
{
    private static readonly HashSet<string> Stop = new(StringComparer.Ordinal)
    {
        // English
        "the", "a", "an", "is", "are", "was", "be", "to", "of", "in", "on", "at", "for", "and", "or", "not", "no", "my", "me", "i", "it", "its",
        "this", "that", "with", "from", "can", "cant", "cannot", "doesnt", "dont", "does", "do", "have", "has", "please", "help", "problem", "issue",
        "work", "working", "when", "how", "what", "why", "you", "we", "our", "your", "get", "got", "will", "just", "any", "but", "by", "as", "up",
        // Arabic (after normalisation)
        "في", "من", "علي", "عن", "الي", "مع", "ده", "دي", "دا", "هو", "هي", "انا", "احنا", "انت", "مش", "لا", "ما", "مفيش", "فيه", "في", "و", "او",
        "يا", "كل", "بس", "لما", "لو", "ان", "انه", "اللي", "الذي", "التي", "هذا", "هذه", "عند", "عندي", "مشكله", "مشكلة", "ممكن", "لسه", "خالص",
        "بيقول", "بيطلع", "حاجه", "شغال", "بيشتغل", "يشتغل", "ازاي", "ليه", "امتي", "تم", "كان", "كانت", "بقي", "عايز", "محتاج", "ساعدني",
    };

    public static string Normalize(string? text)
    {
        if (string.IsNullOrEmpty(text)) return "";
        var sb = new StringBuilder(text.Length);
        foreach (var ch in text.Normalize(NormalizationForm.FormC).ToLowerInvariant())
        {
            var c = ch switch
            {
                'أ' or 'إ' or 'آ' or 'ٱ' => 'ا',
                'ى' => 'ي',
                'ة' => 'ه',
                'ؤ' => 'و',
                'ئ' => 'ي',
                'ـ' => '\0', // tatweel
                _ => ch,
            };
            if (c == '\0') continue;
            var cat = CharUnicodeInfo.GetUnicodeCategory(c);
            if (cat == UnicodeCategory.NonSpacingMark) continue; // tashkeel
            sb.Append(char.IsLetterOrDigit(c) ? c : ' ');
        }
        return sb.ToString();
    }

    /// <summary>Normalised words without common words; Arabic article prefixes removed from longer words.</summary>
    public static IReadOnlyList<string> Tokens(string? text)
    {
        var list = new List<string>();
        foreach (var raw in Normalize(text).Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            var w = raw;
            foreach (var prefix in new[] { "وال", "بال", "فال", "كال", "لل", "ال" })
                if (w.Length >= prefix.Length + 3 && w.StartsWith(prefix, StringComparison.Ordinal)) { w = w[prefix.Length..]; break; }
            if (w.Length < 2 || Stop.Contains(w) || Stop.Contains(raw)) continue;
            list.Add(w);
        }
        return list;
    }

    /// <summary>How well a document matches the query: title words count 3×, tags 2×, body 1×; a word may match by prefix (4+ letters).</summary>
    public static double Score(IReadOnlyList<string> query, string title, IEnumerable<string> tags, string body)
    {
        if (query.Count == 0) return 0;
        var t = Tokens(title).ToHashSet();
        var g = tags.SelectMany(Tokens).ToHashSet();
        var b = Tokens(body).ToHashSet();
        double score = 0;
        var matched = 0;
        foreach (var q in query.Distinct())
        {
            var s = 3 * Hit(q, t) + 2 * Hit(q, g) + Hit(q, b);
            if (s > 0) matched++;
            score += s;
        }
        // Prefer documents that match more of the distinct query words.
        return score * matched / query.Distinct().Count();
    }

    private static double Hit(string q, HashSet<string> words)
    {
        if (words.Contains(q)) return 1;
        if (q.Length >= 4 && words.Any(w => w.Length >= 4 && (w.StartsWith(q, StringComparison.Ordinal) || q.StartsWith(w, StringComparison.Ordinal)))) return 0.7;
        return 0;
    }
}
