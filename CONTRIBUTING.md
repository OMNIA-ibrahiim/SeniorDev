# Contributing

Everyone follows the same routine, every time.

## Branches

| Branch | Who works there |
|---|---|
| `module/indexing` | Indexing pair |
| `module/performance` | Performance pair |
| `module/security` | Security pair |
| `module/rag-sandbox` | RAG and Sandbox pair |
| `dev` | Nobody directly. Finished work is merged here by pull request |
| `main` | Nobody directly. The leader updates it from `dev` at milestones |

Do not create other branches. Replace `module/security` below with your own branch.

---

## 1. Start of every session

```powershell
git checkout module/security
git pull origin module/security
git pull origin dev
```

- First pull: your partner's work. Second pull: everyone else's merged work.
- Commit your own changes before pulling.
- If you get a conflict, fix it now, before writing new code (see "Conflicts").

## 2. Code and commit

```powershell
git add .
git commit -m "feat(security): what you did"
```

Message format: `type(module): what you did`
Types: `feat` (new), `fix` (bug), `docs`, `test`, `chore`.

Commit after each small piece that works.

## 3. End of every session: push

```powershell
git status
git pull origin module/security
git push origin module/security
```

Before pushing:
- Check `git status`. Never commit `.env`, datasets, model weights or passwords.
- Run your tests. They must pass.
- New library? Add it to `modules/<your-module>/requirements.txt`.

Push every session, so your partner and the leader can see your work.

## 4. When a piece is finished and tested: open a pull request

Do not open a PR after every session. Open one only when a piece of work is finished and the tests pass.

1. On GitHub, open a PR from your module branch into **dev**.
2. Fill in the PR template:
   - **What does this PR do?** Two or three sentences.
   - **Related issue:** `Closes #23` (use the real issue number).
   - **Checklist:** tick only what is true.
3. Set the label (`module:*`), the milestone (same as the issue) and a reviewer from **another pair**.
4. Move your card on the board to **In review**.
5. Wait for green CI and one approval.
6. Merge with **Create a merge commit**. Do not squash. Do not delete the branch.

Rules:
- Nobody merges their own PR before it is approved.
- While a PR is open, new pushes to the same branch are added to it. Do not open a second PR.
- If you changed an interface, update `docs/contracts/` in the same PR.

## 5. After the merge

```powershell
git checkout module/security
git pull origin dev
```

Tell the other pairs in the group chat if the change affects them.

---

## Conflicts

When `git pull origin dev` says `CONFLICT`:

1. Do not force-push.
2. Run `git status` to see the conflicted files.
3. Open each file. Keep the right code from both sides, and delete the `<<<<<<<`, `=======` and `>>>>>>>` lines.
4. Run:
   ```powershell
   git add .
   git commit -m "chore: merge dev into module/security"
   ```
5. Run your tests again.
6. Not sure which code is right? Ask the owner of that file or the leader before deleting anything.

---

## Rules

- Never push to `main` or `dev` directly.
- Never commit `.env`, secrets, datasets or model weights. Put datasets in `data/` (git ignores it).
- Do not edit another pair's folder. Open an issue or ask them.
- `modules/shared/` needs approval from all module owners.
- Decisions go in `docs/adr/`, not only in chat.
- Merge small pieces often. Do not wait weeks.
- Board: **In progress** when you start, **In review** when you open the PR. It moves to Done by itself on merge.

## Local setup

Docker Desktop must be running.

```powershell
cp .env.example .env
docker compose up -d
```

---

## Quick reference

**Start of session**
```powershell
git checkout module/security
git pull origin module/security
git pull origin dev
```

**Code and commit**
```powershell
git add .
git commit -m "feat(security): what you did"
```

**End of session**
```powershell
git status
git pull origin module/security
git push origin module/security
```

**Piece finished and tested: pull request**
1. Open a PR from your branch into `dev`.
2. Fill in the PR template (what it does, `Closes #<number>`, honest checklist).
3. Set the label, the milestone and a reviewer from another pair.
4. Wait for green CI and one approval.
5. Merge with "Create a merge commit". Do not squash. Do not delete the branch.

**After the merge**
```powershell
git checkout module/security
git pull origin dev
```
